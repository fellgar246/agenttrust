"""Where a rubric's labels live, and the checks that keep a secret out of them.

Loading redacts the project's known secrets again and rejects an example that still
contains a possible secret. The dataset hash is the canonical hash of the file.
"""

from __future__ import annotations

import json
from pathlib import PurePosixPath

from agenttrust_core.config.diagnostics import ConfigIssue, IssueCode
from agenttrust_core.config.hashing import HashKind, config_hash
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.models.base import Sha256Digest
from agenttrust_core.models.config.calibration import CalibrationLabelsFile, ShownTrial
from agenttrust_core.models.config.rubric import RubricFile
from agenttrust_core.redaction import Redactor
from agenttrust_core.redaction.scan import find_in_text

__all__ = [
    "calibration_suite",
    "dataset_hash",
    "default_labels_path",
    "expected_parts",
    "label_issues",
    "project_redactor",
    "redacted_trial",
    "rubric_key",
    "secret_kinds",
    "shown_parts",
]

_LABEL_SUFFIXES = (".yaml", ".yml")


def rubric_key(rubric: str) -> str:
    """``rubrics/refund_quality.yaml`` without its suffix, for directories and cassettes."""
    path = PurePosixPath(rubric)
    if path.suffix in _LABEL_SUFFIXES:
        path = path.with_suffix("")
    return path.as_posix()


def default_labels_path(rubric: str) -> str:
    """The label file a rubric uses when ``--labels`` is not given."""
    return f"calibrations/{rubric_key(rubric)}/labels.yaml"


def calibration_suite(rubric: str) -> str:
    """The cassette suite of a calibration, under the judges' cassette directory.

    The file is ``<cassettes>/judges/calibration/<rubric>/<example>.jsonl``.
    """
    return f"calibration/{rubric_key(rubric)}"


def dataset_hash(labels: CalibrationLabelsFile) -> Sha256Digest:
    """Canonical hash of a label dataset. ``description`` is not part of it."""
    return config_hash(HashKind.CALIBRATION, labels)


def project_redactor(project: LoadedProject) -> Redactor:
    """The project's known secret values."""
    return Redactor(project.secrets.values())


def shown_parts(trial: ShownTrial) -> frozenset[str]:
    """The parts a frozen trial actually contains."""
    present: set[str] = set()
    if trial.input is not None:
        present.add("input")
    if trial.output is not None:
        present.add("output")
    if trial.tool_calls is not None:
        present.add("tool_calls")
    return frozenset(present)


def expected_parts(rubric: RubricFile) -> frozenset[str]:
    """The parts ``shown_trial`` would include for this rubric."""
    present: set[str] = set()
    if "input" in rubric.sees:
        present.add("input")
    if "output" in rubric.sees:
        present.add("output")
    if "trajectory" in rubric.sees:
        present.add("tool_calls")
    return frozenset(present)


def _trial_text(trial: ShownTrial) -> str:
    return json.dumps(trial.model_dump(mode="json"), ensure_ascii=False, sort_keys=True)


def secret_kinds(trial: ShownTrial, redactor: Redactor) -> tuple[str, ...]:
    """Kinds of possible secret in ``trial``. The secret itself is not returned.

    A value the project already knows is a ``secret`` even after it would be redacted.
    A format or an entropy hit that remains is reported under its own kind.
    """
    text = _trial_text(trial)
    kinds: list[str] = []
    if redactor and redactor.redact(text) != text:
        kinds.append("secret")
    for _start, _end, kind in find_in_text(text, known=redactor or None):
        if kind not in kinds:
            kinds.append(kind)
    return tuple(kinds)


def redacted_trial(trial: ShownTrial, redactor: Redactor) -> ShownTrial:
    """``trial`` with the project's known secrets replaced.

    A trial that contains none is returned unchanged.
    """
    if not redactor:
        return trial
    text = _trial_text(trial)
    cleaned = redactor.redact(text)
    if cleaned == text:
        return trial
    return ShownTrial.model_validate_json(cleaned)


def label_issues(
    project: LoadedProject, path: str, labels: CalibrationLabelsFile
) -> tuple[ConfigIssue, ...]:
    """Problems in one label file: a missing rubric, a trial that does not match it, a secret."""
    issues: list[ConfigIssue] = []
    loaded = project.rubrics.get(labels.rubric)
    if loaded is None:
        issues.append(
            project.issue(
                IssueCode.UNKNOWN_REFERENCE,
                path,
                ("rubric",),
                f"rubric '{labels.rubric}' is not in the project",
                suggestion="name a rubric file a suite uses, or add that rubric",
            )
        )
    redactor = project_redactor(project)
    for index, example in enumerate(labels.examples):
        if loaded is not None and shown_parts(example.trial) != expected_parts(loaded.model):
            issues.append(
                project.issue(
                    IssueCode.INVALID_VALUE,
                    path,
                    ("examples", index, "trial"),
                    f"example '{example.id}' does not show the parts rubric "
                    f"'{labels.rubric}' shows the judge",
                    suggestion="freeze the trial with the same parts as the rubric's sees",
                )
            )
        kinds = secret_kinds(example.trial, redactor)
        if kinds:
            issues.append(
                project.issue(
                    IssueCode.SECRET_IN_PLAIN_FIELD,
                    path,
                    ("examples", index, "trial"),
                    f"example '{example.id}' contains a possible secret ({', '.join(kinds)})",
                    suggestion="remove it from the frozen trial; the judge is shown this text",
                )
            )
    return tuple(issues)
