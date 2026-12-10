"""Layout of the result store (``.agenttrust/``) and the keys of every record.

::

    .agenttrust/                      0700
    ├── LAYOUT                        "1"
    ├── .gitignore                    "*"
    ├── experiments/<exp_id>.json     Experiment, written once
    ├── gate-decisions/<gdc_id>.json  GateDecision, written once
    ├── gate-overrides/<ovr_id>.json  GateOverride, written once; it does not edit the decision
    ├── calibrations/<cal_id>.json    JudgeCalibrationRecord, written once
    ├── benchmarks/<ben_id>.json      BenchmarkResult, written once
    ├── tags/<name>                   the run id the tag points at
    ├── runs/<run_id>/
    │   ├── manifest.json             RunManifest, rewritten atomically
    │   ├── config/…                  raw, uninterpolated configuration files
    │   ├── trials/<trial_id>.json    TrialRecord, immutable
    │   ├── traces/<trial_id>.jsonl   trace of one trial, immutable
    │   ├── artifacts/<trial_id>/…    sandbox artifacts
    │   ├── reports/…                 report.html, report.json, junit.xml
    │   └── logs/run.log
    ├── cache/judge/<sha256>.json     CachedJudgment, by the hash of rubric, model and trial
    └── tmp/                          temporary files of atomic writes

References stored in records (``trace_ref``, artifact names) are relative to the run
directory, so a run can be moved or uploaded without rewriting them.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Final

from agenttrust_core.errors import InvalidObjectKeyError
from agenttrust_core.models.ids import is_valid_id
from agenttrust_core.providers.base import validate_object_key

__all__ = [
    "ARTIFACT_SECTIONS",
    "BENCHMARKS_PREFIX",
    "CALIBRATIONS_PREFIX",
    "EXPERIMENTS_PREFIX",
    "GATE_DECISIONS_PREFIX",
    "GATE_OVERRIDES_PREFIX",
    "GITIGNORE_FILE",
    "HOME_ENV",
    "LAYOUT_FILE",
    "LAYOUT_VERSION",
    "MANIFEST_NAME",
    "RUNS_PREFIX",
    "STORE_DIR",
    "TAGS_PREFIX",
    "TEMP_DIR",
    "artifact_key",
    "benchmark_result_key",
    "calibration_id_from_key",
    "calibration_key",
    "experiment_id_from_key",
    "experiment_key",
    "gate_decision_id_from_key",
    "gate_decision_key",
    "gate_override_id_from_key",
    "gate_override_key",
    "judge_cache_key",
    "manifest_key",
    "run_id_from_manifest_key",
    "run_prefix",
    "store_root",
    "tag_key",
    "trace_key",
    "trace_ref",
    "trial_key",
    "trials_prefix",
]

LAYOUT_VERSION: Final = 1
LAYOUT_FILE: Final = "LAYOUT"
GITIGNORE_FILE: Final = ".gitignore"
STORE_DIR: Final = ".agenttrust"
HOME_ENV: Final = "AGENTTRUST_HOME"
"""Environment variable that moves the store out of ``<project root>/.agenttrust``."""
TEMP_DIR: Final = "tmp"
RUNS_PREFIX: Final = "runs/"
EXPERIMENTS_PREFIX: Final = "experiments/"
GATE_DECISIONS_PREFIX: Final = "gate-decisions/"
GATE_OVERRIDES_PREFIX: Final = "gate-overrides/"
CALIBRATIONS_PREFIX: Final = "calibrations/"
BENCHMARKS_PREFIX: Final = "benchmarks/"
JUDGE_CACHE_PREFIX: Final = "cache/judge/"
_CACHE_KEY: Final = re.compile(r"[0-9a-f]{64}\Z")
TAGS_PREFIX: Final = "tags/"
_TAG_NAME: Final = re.compile(r"[a-z0-9][a-z0-9._-]*\Z")
MANIFEST_NAME: Final = "manifest.json"
ARTIFACT_SECTIONS: Final = frozenset({"config", "artifacts", "reports", "logs"})
"""Run subdirectories that ``write_artifact`` may write to."""


def store_root(project_root: Path, environ: Mapping[str, str] | None = None) -> Path:
    """Directory of the store: ``$AGENTTRUST_HOME`` if set, else ``<root>/.agenttrust``.

    A relative ``AGENTTRUST_HOME`` is resolved against the project root.
    """
    home = (os.environ if environ is None else environ).get(HOME_ENV, "").strip()
    if not home:
        return project_root / STORE_DIR
    return project_root / Path(home).expanduser()


def _run_id(run_id: str) -> str:
    if not is_valid_id(run_id, "run"):
        raise InvalidObjectKeyError(f"{run_id[:60]!r} is not a run id")
    return run_id


def _trial_id(trial_id: str) -> str:
    if not is_valid_id(trial_id, "trl"):
        raise InvalidObjectKeyError(f"{trial_id[:60]!r} is not a trial id")
    return trial_id


def run_prefix(run_id: str) -> str:
    return f"{RUNS_PREFIX}{_run_id(run_id)}/"


def manifest_key(run_id: str) -> str:
    return run_prefix(run_id) + MANIFEST_NAME


def trials_prefix(run_id: str) -> str:
    return run_prefix(run_id) + "trials/"


def trial_key(run_id: str, trial_id: str) -> str:
    return f"{trials_prefix(run_id)}{_trial_id(trial_id)}.json"


def trace_ref(trial_id: str) -> str:
    """Reference to a trial's trace, relative to the run directory."""
    return f"traces/{_trial_id(trial_id)}.jsonl"


def trace_key(run_id: str, trial_id: str) -> str:
    return run_prefix(run_id) + trace_ref(trial_id)


def artifact_key(run_id: str, name: str) -> str:
    """Key of an artifact; ``name`` is relative to the run directory (``reports/x.html``)."""
    section = validate_object_key(name).split("/", 1)[0]
    if section not in ARTIFACT_SECTIONS or "/" not in name:
        allowed = ", ".join(f"{s}/" for s in sorted(ARTIFACT_SECTIONS))
        raise InvalidObjectKeyError(f"artifact {name[:120]!r} must be under one of {allowed}")
    return run_prefix(run_id) + name


def _experiment_id(experiment_id: str) -> str:
    if not is_valid_id(experiment_id, "exp"):
        raise InvalidObjectKeyError(f"{experiment_id[:60]!r} is not an experiment id")
    return experiment_id


def experiment_key(experiment_id: str) -> str:
    return f"{EXPERIMENTS_PREFIX}{_experiment_id(experiment_id)}.json"


def tag_key(tag: str) -> str:
    """Key of a tag file. The file holds the run id and a newline, nothing else."""
    if _TAG_NAME.fullmatch(tag) is None:
        raise InvalidObjectKeyError(
            f"tag {tag[:60]!r} must start with a lowercase letter or digit and use only "
            "lowercase letters, digits, dots, underscores and hyphens"
        )
    return f"{TAGS_PREFIX}{tag}"


def _gate_decision_id(decision_id: str) -> str:
    if not is_valid_id(decision_id, "gdc"):
        raise InvalidObjectKeyError(f"{decision_id[:60]!r} is not a gate decision id")
    return decision_id


def gate_decision_key(decision_id: str) -> str:
    return f"{GATE_DECISIONS_PREFIX}{_gate_decision_id(decision_id)}.json"


def gate_decision_id_from_key(key: str) -> str | None:
    """The decision id if ``key`` is a gate decision record, else ``None``."""
    prefix = GATE_DECISIONS_PREFIX
    if key.count("/") != 1 or not key.startswith(prefix) or not key.endswith(".json"):
        return None
    decision_id = key[len(prefix) : -len(".json")]
    if is_valid_id(decision_id, "gdc"):
        return decision_id
    return None


def _gate_override_id(override_id: str) -> str:
    if not is_valid_id(override_id, "ovr"):
        raise InvalidObjectKeyError(f"{override_id[:60]!r} is not a gate override id")
    return override_id


def gate_override_key(override_id: str) -> str:
    return f"{GATE_OVERRIDES_PREFIX}{_gate_override_id(override_id)}.json"


def gate_override_id_from_key(key: str) -> str | None:
    """The override id if ``key`` is a gate override record, else ``None``."""
    prefix = GATE_OVERRIDES_PREFIX
    if key.count("/") != 1 or not key.startswith(prefix) or not key.endswith(".json"):
        return None
    override_id = key[len(prefix) : -len(".json")]
    if is_valid_id(override_id, "ovr"):
        return override_id
    return None


def _calibration_id(calibration_id: str) -> str:
    if not is_valid_id(calibration_id, "cal"):
        raise InvalidObjectKeyError(f"{calibration_id[:60]!r} is not a judge calibration id")
    return calibration_id


def judge_cache_key(key: str) -> str:
    """Where a judge's answer is cached; ``key`` is a sha256 hex digest."""
    if _CACHE_KEY.match(key) is None:
        raise InvalidObjectKeyError(f"{key[:70]!r} is not a judge cache key")
    return f"{JUDGE_CACHE_PREFIX}{key}.json"


def calibration_key(calibration_id: str) -> str:
    return f"{CALIBRATIONS_PREFIX}{_calibration_id(calibration_id)}.json"


def benchmark_result_key(result_id: str) -> str:
    if not is_valid_id(result_id, "ben"):
        raise InvalidObjectKeyError(f"{result_id[:60]!r} is not a benchmark result id")
    return f"{BENCHMARKS_PREFIX}{result_id}.json"


def calibration_id_from_key(key: str) -> str | None:
    """The calibration id if ``key`` is a judge calibration record, else ``None``."""
    prefix = CALIBRATIONS_PREFIX
    if key.count("/") != 1 or not key.startswith(prefix) or not key.endswith(".json"):
        return None
    calibration_id = key[len(prefix) : -len(".json")]
    if is_valid_id(calibration_id, "cal"):
        return calibration_id
    return None


def experiment_id_from_key(key: str) -> str | None:
    """The experiment id if ``key`` is an experiment record, else ``None``."""
    if key.count("/") != 1 or not key.startswith(EXPERIMENTS_PREFIX) or not key.endswith(".json"):
        return None
    experiment_id = key[len(EXPERIMENTS_PREFIX) : -len(".json")]
    if is_valid_id(experiment_id, "exp"):
        return experiment_id
    return None


def run_id_from_manifest_key(key: str) -> str | None:
    """The run id if ``key`` is a run manifest key, else ``None``."""
    parts = key.split("/")
    if (
        len(parts) == 3
        and f"{parts[0]}/" == RUNS_PREFIX
        and parts[2] == MANIFEST_NAME
        and is_valid_id(parts[1], "run")
    ):
        return parts[1]
    return None
