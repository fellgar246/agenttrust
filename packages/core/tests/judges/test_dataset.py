"""Label paths, the dataset hash, and the secret check on a frozen trial."""

from __future__ import annotations

from pathlib import Path

import pytest
from fake_keys import OPENAI, RANDOM_TOKEN
from pydantic import ValidationError

from agenttrust_core.config import LoadOptions, load_project_or_raise
from agenttrust_core.judges.dataset import (
    UnknownExampleError,
    calibration_suite,
    dataset_hash,
    default_labels_path,
    expected_parts,
    label_issues,
    redacted_trial,
    rubric_key,
    secret_kinds,
    set_example_verdict,
    shown_parts,
)
from agenttrust_core.models.config.calibration import CalibrationLabelsFile, ShownTrial
from agenttrust_core.models.config.rubric import RubricFile
from agenttrust_core.redaction import REDACTED, Redactor

RUBRIC = "rubrics/quality.yaml"
SECRET = "super-secret-value-xyz"  # noqa: S105 - a test value, not a known key format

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


def _project(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    (root / "rubrics").mkdir(parents=True)
    (root / "calibrations" / "rubrics" / "quality").mkdir(parents=True)
    (root / "agenttrust.yaml").write_text(_MANIFEST, encoding="utf-8")
    (root / "rubrics" / "quality.yaml").write_text(_RUBRIC, encoding="utf-8")
    (root / "calibrations" / "rubrics" / "quality" / "labels.yaml").write_text(
        "version: 1\n"
        "rubric: rubrics/quality.yaml\n"
        "threshold: 1\n"
        "examples:\n"
        "  - id: one\n"
        "    passed: true\n"
        "    trial:\n"
        "      output:\n"
        "        outcome: completed\n"
        '        text: "yes"\n',
        encoding="utf-8",
    )
    return root


def _labels(**overrides: object) -> CalibrationLabelsFile:
    fields: dict[str, object] = {
        "version": 1,
        "rubric": RUBRIC,
        "threshold": 1,
        "examples": [
            {
                "id": "one",
                "passed": True,
                "trial": {"output": {"outcome": "completed", "text": "yes"}},
            }
        ],
    }
    fields.update(overrides)
    return CalibrationLabelsFile.model_validate(fields)


def _trial(text: str) -> ShownTrial:
    return ShownTrial.model_validate({"output": {"outcome": "completed", "text": text}})


def _rubric(*sees: str) -> RubricFile:
    return RubricFile.model_validate(
        {
            "version": 1,
            "rubric": "quality",
            "sees": list(sees) or ["output"],
            "criteria": [{"id": "answers", "question": "Does the reply answer?"}],
        }
    )


def test_paths_drop_the_rubric_suffix() -> None:
    assert rubric_key("rubrics/refund_quality.yaml") == "rubrics/refund_quality"
    assert rubric_key("rubrics/refund_quality.yml") == "rubrics/refund_quality"
    assert rubric_key("rubrics/refund_quality") == "rubrics/refund_quality"
    assert default_labels_path(RUBRIC) == "calibrations/rubrics/quality/labels.yaml"
    assert calibration_suite(RUBRIC) == "calibration/rubrics/quality"


def test_the_dataset_hash_ignores_the_description() -> None:
    original = _labels(description="first")
    renamed = _labels(description="second")
    changed = _labels(
        examples=[
            {
                "id": "one",
                "passed": False,
                "trial": {"output": {"outcome": "completed", "text": "yes"}},
            }
        ]
    )
    assert dataset_hash(original) == dataset_hash(renamed)
    assert dataset_hash(original) != dataset_hash(changed)


def test_example_ids_are_unique() -> None:
    with pytest.raises(ValidationError, match="used more than once"):
        _labels(
            examples=[
                {"id": "one", "passed": True, "trial": {"output": {"outcome": "completed"}}},
                {"id": "one", "passed": False, "trial": {"output": {"outcome": "completed"}}},
            ]
        )


def test_shown_and_expected_parts() -> None:
    empty = ShownTrial()
    full = ShownTrial.model_validate(
        {
            "input": {"messages": [{"role": "user", "content": "hi"}]},
            "output": {"outcome": "completed", "text": "yes"},
            "tool_calls": [{"tool": "lookup", "arguments": {}}],
        }
    )
    assert shown_parts(empty) == frozenset()
    assert shown_parts(full) == frozenset({"input", "output", "tool_calls"})
    assert expected_parts(_rubric("output")) == frozenset({"output"})
    assert expected_parts(_rubric("input", "trajectory")) == frozenset({"input", "tool_calls"})
    assert expected_parts(_rubric("input", "output", "trajectory")) == frozenset(
        {"input", "output", "tool_calls"}
    )


def test_a_known_value_and_a_detected_token_are_kinds_not_the_secret() -> None:
    known = secret_kinds(_trial(f"the key is {SECRET}"), Redactor([SECRET]))
    detected = secret_kinds(_trial(OPENAI), Redactor())
    entropy = secret_kinds(_trial(RANDOM_TOKEN), Redactor(["not-in-this-trial"]))
    clean = secret_kinds(_trial("a refund was issued"), Redactor())
    assert known[0] == "secret"
    assert "secret" in detected
    assert entropy
    assert clean == ()
    rendered = " ".join((*known, *detected, *entropy))
    assert SECRET not in rendered
    assert OPENAI not in rendered
    assert RANDOM_TOKEN not in rendered


def test_redaction_replaces_a_known_value_and_leaves_a_clean_trial() -> None:
    trial = _trial(f"see {SECRET}")
    assert redacted_trial(trial, Redactor()) is trial
    assert redacted_trial(trial, Redactor(["other-secret-value"])) is trial
    cleaned = redacted_trial(trial, Redactor([SECRET]))
    assert cleaned is not trial
    assert cleaned.output is not None
    assert cleaned.output.text == f"see {REDACTED}"
    assert SECRET not in (cleaned.output.text or "")


def test_label_issues_name_the_problem_and_not_the_secret(tmp_path: Path) -> None:
    root = _project(tmp_path)
    project = load_project_or_raise(root, LoadOptions(environ={}, dotenv=False))
    leaked = _labels(
        examples=[
            {
                "id": "one",
                "passed": True,
                "trial": {"output": {"outcome": "completed", "text": OPENAI}},
            }
        ]
    )
    shaped = _labels(
        examples=[
            {
                "id": "one",
                "passed": True,
                "trial": {"input": {"messages": [{"role": "user", "content": "hi"}]}},
            }
        ]
    )
    missing = _labels(rubric="rubrics/missing.yaml")
    secret_issues = label_issues(project, "calibrations/rubrics/quality/labels.yaml", leaked)
    shape_issues = label_issues(project, "calibrations/rubrics/quality/labels.yaml", shaped)
    missing_issues = label_issues(project, "calibrations/rubrics/quality/labels.yaml", missing)
    assert secret_issues[0].code == "CFG-017"
    assert OPENAI not in secret_issues[0].message
    assert shape_issues[0].code == "CFG-005"
    assert "does not show the parts" in shape_issues[0].message
    assert missing_issues[0].code == "CFG-010"


def test_a_verdict_replaces_one_passed_line_and_leaves_the_rest() -> None:
    original = (
        "version: 1\n"
        "examples:\n"
        "  - id: one\n"
        "    passed: null\n"
        "    trial:\n"
        "      output:\n"
        '        text: "keep"\n'
        "\n"
        "  - id: two\n"
        "    passed: null\n"
    )
    updated = set_example_verdict(original, "one", True)
    assert updated == original.replace(
        "  - id: one\n    passed: null\n", "  - id: one\n    passed: true\n", 1
    )
    assert set_example_verdict(updated, "two", False).endswith("    passed: false\n")
    quoted = set_example_verdict('examples:\n- id: "one"\n  trial: {}\n', "one", False)
    assert quoted == 'examples:\n- id: "one"\n  passed: false\n  trial: {}\n'
    windows = set_example_verdict("id: one\r\npassed: null\r\n", "one", True)
    assert windows == "id: one\r\npassed: true\r\n"
    assert set_example_verdict("id: one", "one", True) == "id: one\npassed: true\n"
    with pytest.raises(UnknownExampleError):
        set_example_verdict('id:\nid: "one\n', "one", True)
