"""Repeat a quickstart gate on independent copies of the same result store."""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
from typing import Any

from ruamel.yaml import YAML

from agenttrust_core.errors import StoreError
from agenttrust_core.models.domain import GateDecision
from agenttrust_core.models.enums import RunStatus, RunTrigger, TrialStatus
from agenttrust_core.store import open_local_store

_QUICKSTART = Path(__file__).resolve().parents[1] / "examples/quickstart"
_CASES = ("order-status", "refund-wrong-email", "refund-unknown-order")
_REPETITIONS = 10
_MINIMUM_PERCENT = 98
_GATE = """\
version: 1
gate: stability
on_inconclusive:
  action: rerun
  max_extra_trials: 3
conditions:
  - id: functional-success
    metric: task_success_rate
    suite: functional
    op: ">="
    value: 0.9
"""
_CONDITION_ID = re.compile(r"[a-z0-9][a-z0-9-]*")
_MISSING = object()
_VOLATILE_FIELDS = {"id", "created_at", "signature", "inputs_digest"}
_TrialIdentity = tuple[str, str, int]


class StabilityError(Exception):
    """A check could not produce a usable stability sample."""


@dataclass(frozen=True)
class Sample:
    decision: GateDecision
    extension_trials: Mapping[str, _TrialIdentity]


def _evidence(
    ref: str, extension: str | None, trials: Mapping[str, _TrialIdentity]
) -> str | list[str | int]:
    kind, _, target = ref.partition(":")
    trial_id, _, _ = target.partition("/")
    if kind == "run" and target == extension:
        return [kind, "extension"]
    if kind in {"trial", "span"} and trial_id in trials:
        # Preserve the trial's logical identity and each reference's type and position.
        return [kind, "extension", *trials[trial_id]]
    return ref


def project(sample: Sample) -> dict[str, Any]:
    """Keep all decision fields except volatile metadata and identifiers."""
    decision = sample.decision
    result = decision.model_dump(mode="json", exclude=_VOLATILE_FIELDS)
    result["extension_run_id"] = decision.extension_run_id is not None
    for condition in result["conditions"]:
        condition["evidence_refs"] = [
            _evidence(ref, decision.extension_run_id, sample.extension_trials)
            for ref in condition["evidence_refs"]
        ]
    return result


def _differences(expected: Any, actual: Any, path: str = "") -> list[str]:
    if isinstance(expected, dict) and isinstance(actual, dict):
        return [
            difference
            for name in sorted(expected.keys() | actual.keys())
            for difference in _differences(
                expected.get(name, _MISSING),
                actual.get(name, _MISSING),
                f"{path}.{name}" if path else name,
            )
        ]
    if isinstance(expected, list) and isinstance(actual, list):
        differences = [f"{path}.length"] if len(expected) != len(actual) else []
        for index, (left, right) in enumerate(zip(expected, actual, strict=False)):
            label = str(index)
            if path == "conditions" and _CONDITION_ID.fullmatch(left["id"]):
                label = left["id"]
            differences.extend(_differences(left, right, f"{path}[{label}]"))
        return differences
    return [path] if expected != actual else []


def compare(samples: Sequence[Sample]) -> tuple[bool, str]:
    """Compare against the first decision and report field paths without values."""
    first = project(samples[0])
    differences = [
        (iteration, fields)
        for iteration, sample in enumerate(samples[1:], 2)
        if (fields := _differences(first, project(sample)))
    ]
    matches = len(samples) - len(differences)
    percent = matches * 100 / len(samples)
    passed = matches * 100 >= _MINIMUM_PERCENT * len(samples)
    lines = [
        f"quickstart / stability: {matches}/{len(samples)} identical ({percent:.1f}%).",
        f"Required agreement: {_MINIMUM_PERCENT}%.",
        "Extra trials per check: " + ", ".join(str(item.decision.extra_trials) for item in samples),
    ]
    for iteration, fields in differences:
        lines.append(f"Check {iteration} differs from check 1 in {', '.join(fields)}.")
    return passed, "\n".join(lines) + "\n"


def _prepare(directory: Path) -> Path:
    root = shutil.copytree(
        _QUICKSTART,
        directory / "quickstart",
        ignore=shutil.ignore_patterns(".agenttrust", ".env", "__pycache__"),
    )
    (root / "gates/stability.yaml").write_text(_GATE, encoding="utf-8")
    manifest = root / "agenttrust.yaml"
    yaml = YAML()
    config = yaml.load(manifest)
    config["gates"].append("gates/stability.yaml")
    yaml.dump(config, manifest)
    return root


def _cli(root: Path, home: Path, stage: str, *args: str, exits: tuple[int, ...]) -> bytes:
    env = {**os.environ, "AGENTTRUST_HOME": str(home)}
    for variable in ("AGENTTRUST_SIGNING_KEY", "ANTHROPIC_API_KEY"):
        env.pop(variable, None)
    completed = subprocess.run(  # noqa: S603 - fixed interpreter and AgentTrust CLI module
        [sys.executable, "-m", "agenttrust_cli", *args, "--project", str(root), "--no-color"],
        env=env,
        capture_output=True,
        check=False,
    )
    if completed.returncode not in exits:
        raise StabilityError(f"{stage} failed with CLI exit {completed.returncode}.")
    return completed.stdout


def _sample(root: Path, home: Path, base_id: str, iteration: int) -> Sample:
    output = _cli(
        root,
        home,
        f"Check {iteration}",
        "gate",
        "check",
        "stability",
        "--run",
        base_id,
        "--format",
        "json",
        exits=(0, 1),
    )
    decision = GateDecision.model_validate_json(output)
    extension_id = decision.extension_run_id
    if extension_id is None or not any(condition.extra_trials for condition in decision.conditions):
        raise StabilityError(f"Check {iteration} did not add adaptive trials.")
    store = open_local_store(root, environ={"AGENTTRUST_HOME": str(home)})
    run = store.get_run(extension_id).run
    if (
        run.status is not RunStatus.COMPLETED
        or run.stop_reason is not None
        or run.trigger is not RunTrigger.RERUN
        or run.extends != base_id
        or run.counts.error
        or run.counts.timeout
    ):
        raise StabilityError(f"Check {iteration} did not complete its adaptive extension cleanly.")
    trials = {
        trial.id: (trial.suite, trial.test_case_id, trial.attempt)
        for record in store.iter_trials(extension_id)
        if (trial := record.trial).status in (TrialStatus.PASSED, TrialStatus.FAILED)
    }
    if len(trials) != decision.extra_trials or len(set(trials.values())) != len(trials):
        raise StabilityError(f"Check {iteration} reported inconsistent adaptive trials.")
    return Sample(decision, trials)


def run_checks(directory: Path) -> list[Sample]:
    root = _prepare(directory)
    base = directory / "base"
    cases = [arg for case in _CASES for arg in ("--case", case)]
    _cli(
        root,
        base,
        "Quickstart base run",
        "run",
        "--seed",
        "7",
        "--model-mode",
        "live",
        *cases,
        exits=(0,),
    )
    store = open_local_store(root, environ={"AGENTTRUST_HOME": str(base)})
    (summary,) = store.list_runs(limit=1)
    samples = []
    for iteration in range(1, _REPETITIONS + 1):
        home = shutil.copytree(base, directory / f"check-{iteration}")
        samples.append(_sample(root, home, summary.run_id, iteration))
    return samples


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--report", type=Path, required=True, help="Write only the comparison summary."
    )
    arguments = parser.parse_args(argv)
    started = monotonic()
    try:
        with TemporaryDirectory(prefix="agenttrust-gate-stability-") as directory:
            passed, report = compare(run_checks(Path(directory)))
    except StabilityError as error:
        passed, report = False, f"{error}\n"
    except (OSError, StoreError, ValueError):
        passed, report = False, "Could not read the quickstart run or a gate decision.\n"
    report += f"Elapsed time: {monotonic() - started:.1f} seconds.\n"
    arguments.report.write_text(report, encoding="utf-8")
    sys.stdout.write(report)
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
