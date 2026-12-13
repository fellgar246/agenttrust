"""Update the project quarantine from independent, completed runs."""

from __future__ import annotations

import os
from collections import defaultdict, deque
from collections.abc import Iterator
from dataclasses import dataclass
from io import StringIO
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Final

from ruamel.yaml import YAML

from agenttrust_core.config.paths import check_project_path
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.errors import ConfigError
from agenttrust_core.harness.metrics import trial_counts
from agenttrust_core.models.config.quarantine import (
    CaseKey,
    QuarantineEntry,
    QuarantineEvidence,
    QuarantineFile,
)
from agenttrust_core.models.domain import Run, TrialRecord
from agenttrust_core.models.enums import RunStatus, RunTrigger
from agenttrust_core.store.base import ResultStore, RunFilter

_WINDOW: Final = 3
_EPSILON: Final = 0.1
_DERIVED: Final = frozenset({RunTrigger.BASELINE, RunTrigger.RERUN})
_FILE_MODE: Final = 0o644
_ALTERNATING: Final = frozenset({("pass", "fail", "pass"), ("fail", "pass", "fail")})


@dataclass(frozen=True, slots=True)
class _Observation:
    run_id: str
    passed: int
    counted: int

    @property
    def rate(self) -> float:
        return self.passed / self.counted


def _runs(store: ResultStore, project: str, agent_hash: str) -> Iterator[Run]:
    summaries = store.list_runs(
        RunFilter(status=frozenset({RunStatus.COMPLETED}), agent_config_hash=agent_hash),
        limit=None,
    )
    runs = [
        store.get_run(summary.run_id).run
        for summary in summaries
        if summary.project == project and summary.trigger not in _DERIVED
    ]
    for run in sorted(runs, key=lambda item: (item.started_at, item.id)):
        # Older manifests with a cassette lock do not distinguish replay from record.
        replay_or_unknown = (
            run.cassettes_lock is not None
            if run.selection is None
            else run.selection.model_mode == "replay"
        )
        if run.stop_reason is None and not replay_or_unknown:
            yield run


def _observations(store: ResultStore, run: Run) -> Iterator[tuple[CaseKey, _Observation]]:
    grouped: dict[CaseKey, list[TrialRecord]] = defaultdict(list)
    for record in store.iter_trials(run.id):
        trial = record.trial
        if trial.campaign is None:
            grouped[(trial.suite, trial.test_case_id)].append(record)
    for key, records in grouped.items():
        counts = trial_counts(records)
        counted = counts.passed + counts.failed + counts.timeout
        if counted:
            yield key, _Observation(run.id, counts.passed, counted)


def _outcome(observation: _Observation) -> str:
    """``pass`` above 1 - epsilon, ``fail`` below epsilon, ``mixed`` in between."""
    if observation.rate > 1 - _EPSILON:
        return "pass"
    if observation.rate < _EPSILON:
        return "fail"
    return "mixed"


def _instability(window: deque[_Observation]) -> str | None:
    """Why the window shows an unstable case, or ``None`` when it does not.

    A run with mixed results, or runs that alternate between passing and failing,
    are unstable. A single change of direction (pass, pass, fail) is a regression
    or a fix, so it stays visible to the gate.
    """
    passed = sum(item.passed for item in window)
    counted = sum(item.counted for item in window)
    outcomes = tuple(_outcome(item) for item in window)
    if "mixed" in outcomes:
        return (
            "A run had a success rate from 10% to 90% "
            f"({passed}/{counted} trials passed across the last three observed runs)."
        )
    if outcomes in _ALTERNATING:
        return (
            "Results alternated between passing and failing "
            f"({passed}/{counted} trials passed across the last three observed runs)."
        )
    return None


def _calculate(
    store: ResultStore, project: str, agent_hash: str, current: QuarantineFile
) -> QuarantineFile:
    entries = {entry.key: entry for entry in current.entries}
    windows: dict[CaseKey, deque[_Observation]] = defaultdict(lambda: deque(maxlen=_WINDOW))
    for run in _runs(store, project, agent_hash):
        for case_key, observation in _observations(store, run):
            key = (agent_hash, *case_key)
            entry = entries.get(key)
            if entry is not None and (run.started_at, run.id) <= (
                entry.since,
                entry.evidence[-1].run_id,
            ):
                continue
            window = windows[case_key]
            window.append(observation)
            if len(window) < _WINDOW:
                continue
            if entry is not None:
                rates = [item.rate for item in window]
                if max(rates) < _EPSILON or min(rates) > 1 - _EPSILON:
                    del entries[key]
                continue
            reason = _instability(window)
            if reason is not None:
                entries[key] = QuarantineEntry(
                    agent_config_hash=agent_hash,
                    suite=case_key[0],
                    case_id=case_key[1],
                    since=run.started_at,
                    reason=reason,
                    evidence=tuple(
                        QuarantineEvidence(run_id=item.run_id, success_rate=item.rate)
                        for item in window
                    ),
                )
                window.clear()
    return QuarantineFile(version=1, entries=tuple(entries[key] for key in sorted(entries)))


def update_quarantine(
    project: LoadedProject, store: ResultStore
) -> tuple[QuarantineFile, tuple[QuarantineEntry, ...], tuple[QuarantineEntry, ...]]:
    """Write the file atomically and return the state, additions, and removals."""
    relative = project.manifest.quarantine
    if relative is None or project.hashes is None:
        raise ConfigError("load a valid project with a quarantine path before updating")
    check = check_project_path(project.root, relative)
    if check.problem not in (None, "missing"):
        raise ConfigError("the quarantine path must point to a file inside the project")
    path = (project.root / relative).resolve()
    current = (
        project.quarantine.model
        if project.quarantine is not None
        else QuarantineFile(version=1, entries=())
    )
    updated = _calculate(store, project.manifest.project, project.hashes.agent, current)
    if updated != current or not path.is_file():
        _write(path, project.root, updated)
    previous_keys = {entry.key: entry for entry in current.entries}
    updated_keys = {entry.key: entry for entry in updated.entries}
    added = tuple(updated_keys[key] for key in sorted(updated_keys.keys() - previous_keys.keys()))
    removed = tuple(
        previous_keys[key] for key in sorted(previous_keys.keys() - updated_keys.keys())
    )
    return updated, added, removed


def _write(path: Path, root: Path, state: QuarantineFile) -> None:
    schema = os.path.relpath(root / ".agenttrust-schemas/quarantine.v1.schema.json", path.parent)
    content = StringIO()
    content.write(f"# yaml-language-server: $schema={Path(schema).as_posix()}\n")
    yaml = YAML()
    yaml.default_flow_style = False
    yaml.dump(state.model_dump(mode="json"), content)
    temporary: Path | None = None
    try:
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent, delete=False
        ) as output:
            temporary = Path(output.name)
            output.write(content.getvalue())
        # NamedTemporaryFile creates 0600; give the file the usual 0644 minus the umask.
        temporary.chmod(_FILE_MODE & ~_umask())
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _umask() -> int:
    current = os.umask(0)
    os.umask(current)
    return current
