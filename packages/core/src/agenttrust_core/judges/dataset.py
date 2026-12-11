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
    "UnknownExampleError",
    "calibration_suite",
    "dataset_hash",
    "default_labels_path",
    "expected_parts",
    "label_issues",
    "project_redactor",
    "redacted_trial",
    "rubric_key",
    "secret_kinds",
    "set_example_verdict",
    "shown_parts",
]


class UnknownExampleError(ValueError):
    """The label file has no example with this id."""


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


def set_example_verdict(text: str, example_id: str, passed: bool) -> str:
    """Set one example's ``passed`` line and leave every other line as it is.

    The verdict is written on the example's existing ``passed`` line, or on a new
    line immediately after its ``id`` when the file has none. The first ``id``
    line with this value is the example. Raises ``UnknownExampleError`` when the
    file has no such line.
    """
    newline = "\r\n" if "\r\n" in text else "\n"
    lines = text.splitlines(keepends=True)
    start = _id_line(lines, example_id)
    if start is None:
        raise UnknownExampleError(example_id)
    indent = _content_indent(lines[start])
    end = _example_end(lines, start, indent)
    prefix = f"{indent}passed:"
    word = "true" if passed else "false"
    for index in range(start + 1, end):
        if lines[index].startswith(prefix):
            ending = lines[index][len(lines[index].rstrip("\r\n")) :]
            lines[index] = f"{prefix} {word}{ending}"
            return "".join(lines)
    if not lines[start].endswith("\n"):
        lines[start] = lines[start] + newline
    lines.insert(start + 1, f"{prefix} {word}{newline}")
    return "".join(lines)


def _id_line(lines: list[str], example_id: str) -> int | None:
    for index, line in enumerate(lines):
        if _id_value(line) == example_id:
            return index
    return None


def _id_value(line: str) -> str | None:
    stripped = line.strip()
    if stripped.startswith("- "):
        stripped = stripped[2:].strip()
    if not stripped.startswith("id:"):
        return None
    value = stripped[3:].strip()
    if value[:1] in {"'", '"'}:
        quote = value[0]
        end = value.find(quote, 1)
        if end < 0:
            return None
        return value[1:end]
    token, _, _rest = value.partition(" ")
    return token or None


def _content_indent(line: str) -> str:
    raw = line.rstrip("\r\n")
    leading = raw[: len(raw) - len(raw.lstrip(" "))]
    if raw.strip().startswith("- "):
        return leading + "  "
    return leading


def _example_end(lines: list[str], start: int, indent: str) -> int:
    width = len(indent)
    for index in range(start + 1, len(lines)):
        line = lines[index]
        if not line.strip():
            continue
        if len(line) - len(line.lstrip(" ")) < width:
            return index
    return len(lines)
