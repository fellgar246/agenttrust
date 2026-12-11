"""Loading ``calibrations/**/labels.yaml`` and the checks on those files."""

from __future__ import annotations

from pathlib import Path

from fake_keys import OPENAI

from agenttrust_core.config import LoadOptions, load_project
from agenttrust_core.config.diagnostics import IssueCode

_MANIFEST = """\
version: 1
project: demo
agent:
  name: assistant
  entrypoint: app.main:run
  model:
    provider: fake
    name: agent-model
judges:
  default:
    provider: fake
    name: judge-model
"""

_RUBRIC = """\
version: 1
rubric: quality
sees: [output]
criteria:
  - id: answers
    question: Does the reply answer?
"""

_LABELS = """\
version: 1
rubric: rubrics/quality.yaml
threshold: 1
description: For people.
examples:
  - id: one
    passed: true
    trial:
      output:
        outcome: completed
        text: "yes"
"""

_SUITE = """\
version: 1
suite: functional
cases:
  - id: one
    input:
      messages:
        - role: user
          content: hello
    expectations:
      - type: llm_judge
        rubric: rubrics/quality.yaml
        threshold: 1
"""


def _write(tmp_path: Path, files: dict[str, str]) -> Path:
    root = tmp_path / "project"
    root.mkdir(parents=True)
    (root / "agenttrust.yaml").write_text(_MANIFEST, encoding="utf-8")
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def test_a_label_file_loads_its_rubric_when_no_suite_does(tmp_path: Path) -> None:
    root = _write(
        tmp_path,
        {"rubrics/quality.yaml": _RUBRIC, "calibrations/rubrics/quality/labels.yaml": _LABELS},
    )
    result = load_project(root, LoadOptions(environ={}, dotenv=False))
    assert result.project is not None
    assert result.ok
    relative = "calibrations/rubrics/quality/labels.yaml"
    assert relative in result.files
    assert relative in result.project.files
    assert relative in result.project.calibrations
    assert "rubrics/quality.yaml" in result.project.rubrics


def test_a_suite_that_already_loaded_the_rubric_is_left_alone(tmp_path: Path) -> None:
    root = _write(
        tmp_path,
        {
            "rubrics/quality.yaml": _RUBRIC,
            "suites/functional.yaml": _SUITE,
            "calibrations/rubrics/quality/labels.yaml": _LABELS,
        },
    )
    manifest = (root / "agenttrust.yaml").read_text(encoding="utf-8")
    (root / "agenttrust.yaml").write_text(
        manifest + "suites:\n  - suites/functional.yaml\n", encoding="utf-8"
    )
    result = load_project(root, LoadOptions(environ={}, dotenv=False))
    assert result.project is not None
    assert result.ok
    assert set(result.project.rubrics) == {"rubrics/quality.yaml"}


def test_a_directory_named_labels_yaml_is_not_a_dataset(tmp_path: Path) -> None:
    root = _write(tmp_path, {})
    (root / "calibrations" / "odd" / "labels.yaml").mkdir(parents=True)
    result = load_project(root, LoadOptions(environ={}, dotenv=False))
    assert result.project is not None
    assert result.project.calibrations == {}


def test_a_label_file_that_does_not_parse_is_an_error(tmp_path: Path) -> None:
    root = _write(tmp_path, {"calibrations/rubrics/quality/labels.yaml": "examples: [\n"})
    result = load_project(root, LoadOptions(environ={}, dotenv=False))
    assert result.project is None
    assert any(issue.severity == "error" for issue in result.issues)


def test_labels_for_one_rubric_cannot_be_split(tmp_path: Path) -> None:
    root = _write(
        tmp_path,
        {
            "rubrics/quality.yaml": _RUBRIC,
            "calibrations/a/labels.yaml": _LABELS,
            "calibrations/b/labels.yaml": _LABELS,
        },
    )
    result = load_project(root, LoadOptions(environ={}, dotenv=False))
    assert result.project is None
    assert any(issue.code == IssueCode.DUPLICATE_ID for issue in result.issues)


def test_a_label_file_names_a_rubric_the_project_does_not_have(tmp_path: Path) -> None:
    notes = _LABELS.replace("rubric: rubrics/quality.yaml", "rubric: notes.txt")
    missing = _LABELS.replace("rubric: rubrics/quality.yaml", "rubric: rubrics/missing.yaml")
    notes_root = _write(tmp_path / "notes", {"calibrations/rubrics/quality/labels.yaml": notes})
    missing_root = _write(
        tmp_path / "missing", {"calibrations/rubrics/quality/labels.yaml": missing}
    )
    notes_result = load_project(notes_root, LoadOptions(environ={}, dotenv=False))
    missing_result = load_project(missing_root, LoadOptions(environ={}, dotenv=False))
    assert notes_result.project is None
    assert missing_result.project is None
    assert any(issue.code == IssueCode.UNKNOWN_REFERENCE for issue in notes_result.issues)
    assert any(issue.code == IssueCode.UNKNOWN_REFERENCE for issue in missing_result.issues)


def test_a_secret_in_an_example_is_rejected_without_quoting_it(tmp_path: Path) -> None:
    leaked = _LABELS.replace('text: "yes"', f'text: "{OPENAI}"')
    root = _write(
        tmp_path,
        {"rubrics/quality.yaml": _RUBRIC, "calibrations/rubrics/quality/labels.yaml": leaked},
    )
    result = load_project(root, LoadOptions(environ={}, dotenv=False))
    assert result.project is None
    assert any(issue.code == IssueCode.SECRET_IN_PLAIN_FIELD for issue in result.issues)
    assert OPENAI not in " ".join(issue.message for issue in result.issues)


def test_a_trial_must_show_the_parts_the_rubric_shows(tmp_path: Path) -> None:
    shaped = _LABELS.replace(
        '      output:\n        outcome: completed\n        text: "yes"',
        "      input:\n        messages:\n          - role: user\n            content: hi",
    )
    root = _write(
        tmp_path,
        {"rubrics/quality.yaml": _RUBRIC, "calibrations/rubrics/quality/labels.yaml": shaped},
    )
    result = load_project(root, LoadOptions(environ={}, dotenv=False))
    assert result.project is None
    assert any(issue.code == IssueCode.INVALID_VALUE for issue in result.issues)


def test_an_unlabeled_example_loads_with_no_verdict(tmp_path: Path) -> None:
    root = _write(
        tmp_path,
        {"rubrics/quality.yaml": _RUBRIC, "calibrations/rubrics/quality/labels.yaml": _LABELS},
    )
    path = root / "calibrations" / "rubrics" / "quality" / "labels.yaml"
    omitted = _LABELS.replace("    passed: true\n", "")
    for text in (_LABELS.replace("passed: true", "passed: null"), omitted):
        path.write_text(text, encoding="utf-8")
        result = load_project(root, LoadOptions(environ={}, dotenv=False))
        assert result.project is not None
        labels = result.project.calibrations["calibrations/rubrics/quality/labels.yaml"].model
        assert labels.examples[0].passed is None
