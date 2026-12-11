"""``agenttrust judge label``: save a verdict, skip, quit, and refuse a bad file."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from agenttrust_cli.commands.judge import _verdict
from agenttrust_cli.main import app

runner = CliRunner()

RUBRIC = "rubrics/quality.yaml"
LABELS = "calibrations/rubrics/quality/labels.yaml"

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
suites:
  - suites/functional.yaml
"""

_RUBRIC = """\
version: 1
rubric: quality
sees: [input, output, trajectory]
criteria:
  - id: answers
    question: Does the reply answer?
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


def _labels(*examples: tuple[str, str | None]) -> str:
    lines = ["version: 1", f"rubric: {RUBRIC}", "threshold: 1", "examples:"]
    for example_id, passed in examples:
        verdict = "null" if passed is None else passed
        lines.extend(
            [
                f"  - id: {example_id}",
                f"    passed: {verdict}",
                "    trial:",
                "      input:",
                "        messages:",
                "          - role: user",
                '            content: "Please refund order 1001."',
                "      tool_calls:",
                "        - tool: lookup_order",
                "          arguments:",
                '            order_id: "1001"',
                "          result:",
                '            id: "1001"',
                "        - tool: verify_identity",
                "          arguments:",
                '            order_id: "1001"',
                "          error: not verified",
                "      output:",
                "        outcome: completed",
                '        text: "Refunded 40.0 USD, reference R-1001."',
            ]
        )
    return "\n".join(lines) + "\n"


def _project(tmp_path: Path, labels: str, *, manifest: str = _MANIFEST) -> Path:
    root = tmp_path / "project"
    (root / "rubrics").mkdir(parents=True)
    (root / "suites").mkdir()
    (root / "calibrations" / "rubrics" / "quality").mkdir(parents=True)
    (root / "agenttrust.yaml").write_text(manifest, encoding="utf-8")
    (root / "suites" / "functional.yaml").write_text(_SUITE, encoding="utf-8")
    (root / "rubrics" / "quality.yaml").write_text(_RUBRIC, encoding="utf-8")
    (root / LABELS).write_text(labels, encoding="utf-8")
    return root


def _file(root: Path) -> str:
    return (root / LABELS).read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("answer", "verdict"),
    [
        ("p", "pass"),
        ("pass", "pass"),
        ("y", "pass"),
        ("yes", "pass"),
        ("f", "fail"),
        ("fail", "fail"),
        ("n", "fail"),
        ("no", "fail"),
        ("s", "skip"),
        ("skip", "skip"),
        ("q", "quit"),
        ("quit", "quit"),
        ("P", "pass"),
        ("", None),
        ("maybe", None),
    ],
)
def test_the_prompt_accepts_short_and_long_answers(answer: str, verdict: str | None) -> None:
    assert _verdict(answer) == verdict


def test_label_saves_each_answer_skips_and_quits(tmp_path: Path) -> None:
    labels = _labels(("one", None), ("two", None), ("three", None), ("four", None))
    root = _project(tmp_path, labels)
    result = runner.invoke(
        app,
        ["judge", "label", RUBRIC, "--project", str(root), "--no-color"],
        input="p\nf\ns\nq\n",
    )
    assert result.exit_code == 0, result.output
    assert "example one (1 of 4 unlabeled)" in result.output
    assert "Does the reply answer?" in result.output
    assert "lookup_order" in result.output
    assert "not verified" in result.output
    assert "saved one: pass" in result.output
    assert "saved two: fail" in result.output
    assert "skipped three" in result.output
    assert "stopped; 2 unlabeled" in result.output
    text = _file(root)
    assert "  - id: one\n    passed: true\n" in text
    assert "  - id: two\n    passed: false\n" in text
    assert "  - id: three\n    passed: null\n" in text
    assert "  - id: four\n    passed: null\n" in text
    assert text.index("id: one") < text.index("id: two") < text.index("id: three")

    resumed = runner.invoke(
        app,
        ["judge", "label", RUBRIC, "--project", str(root), "--no-color"],
        input="p\nq\n",
    )
    assert resumed.exit_code == 0, resumed.output
    assert "example three (1 of 2 unlabeled)" in resumed.output
    assert "example one" not in resumed.output
    assert "saved three: pass" in resumed.output
    assert "  - id: three\n    passed: true\n" in _file(root)
    assert "  - id: four\n    passed: null\n" in _file(root)


def test_a_bad_answer_is_asked_again_and_end_of_input_stops(tmp_path: Path) -> None:
    root = _project(tmp_path, _labels(("one", None), ("two", None)))
    result = runner.invoke(
        app,
        ["judge", "label", RUBRIC, "--project", str(root), "--no-color"],
        input="maybe\np\n",
    )
    assert result.exit_code == 0, result.output
    assert "answer p, f, s or q" in result.output
    assert "saved one: pass" in result.output
    assert "stopped; 1 unlabeled" in result.output
    assert "  - id: two\n    passed: null\n" in _file(root)


def test_labeling_the_last_example_reports_that_none_remain(tmp_path: Path) -> None:
    root = _project(tmp_path, _labels(("one", None)))
    result = runner.invoke(
        app,
        ["judge", "label", "--project", str(root), "--no-color"],
        input="s\n",
    )
    assert result.exit_code == 0, result.output
    assert "1 unlabeled" in result.output
    finished = runner.invoke(
        app,
        ["judge", "label", "--project", str(root), "--no-color"],
        input="p\n",
    )
    assert finished.exit_code == 0, finished.output
    assert "every example has a verdict" in finished.output
    again = runner.invoke(app, ["judge", "label", "--project", str(root), "--no-color"])
    assert again.exit_code == 0, again.output
    assert "every example has a verdict" in again.output


def test_the_labels_option_selects_the_file_when_no_rubric_is_named(tmp_path: Path) -> None:
    root = _project(tmp_path, _labels(("one", None)))
    result = runner.invoke(
        app,
        ["judge", "label", "--project", str(root), "--labels", str(root / LABELS), "--no-color"],
        input="q\n",
    )
    assert result.exit_code == 0, result.output
    assert "example one (1 of 1 unlabeled)" in result.output
    assert "stopped; 1 unlabeled" in result.output


def test_an_unknown_rubric_is_an_error(tmp_path: Path) -> None:
    root = _project(tmp_path, _labels(("one", None)))
    result = runner.invoke(
        app, ["judge", "label", "rubrics/missing.yaml", "--project", str(root), "--no-color"]
    )
    assert result.exit_code == 1
    assert "rubric 'rubrics/missing.yaml' is not in the project" in result.output


def test_a_missing_label_file_is_an_error(tmp_path: Path) -> None:
    root = _project(tmp_path, _labels(("one", None)))
    (root / LABELS).unlink()
    result = runner.invoke(app, ["judge", "label", RUBRIC, "--project", str(root), "--no-color"])
    assert result.exit_code == 1
    assert "no labels" in result.output


def test_a_label_file_passed_with_labels_that_does_not_parse_is_an_error(tmp_path: Path) -> None:
    root = _project(tmp_path, _labels(("one", None)))
    broken = root / "calibrations" / "broken.yaml"
    broken.write_text("examples: [\n", encoding="utf-8")
    result = runner.invoke(
        app,
        ["judge", "label", RUBRIC, "--project", str(root), "--labels", str(broken), "--no-color"],
    )
    assert result.exit_code == 1
    assert "CFG-" in result.output


def test_an_invalid_label_file_is_an_error(tmp_path: Path) -> None:
    root = _project(tmp_path, "version: [\n")
    result = runner.invoke(app, ["judge", "label", RUBRIC, "--project", str(root), "--no-color"])
    assert result.exit_code == 1
    assert "CFG-" in result.output


def test_labels_for_another_rubric_are_an_error(tmp_path: Path) -> None:
    root = _project(tmp_path, _labels(("one", None)))
    other = _RUBRIC.replace("rubric: quality", "rubric: other")
    (root / "rubrics" / "other.yaml").write_text(other, encoding="utf-8")
    target = root / "calibrations" / "rubrics" / "other" / "labels.yaml"
    target.parent.mkdir(parents=True)
    target.write_text(
        _labels(("one", None)).replace(RUBRIC, "rubrics/other.yaml"), encoding="utf-8"
    )
    result = runner.invoke(
        app,
        ["judge", "label", RUBRIC, "--project", str(root), "--labels", str(target), "--no-color"],
    )
    assert result.exit_code == 1
    assert "are for 'rubrics/other.yaml'" in result.output


def test_labels_outside_the_project_are_an_error(tmp_path: Path) -> None:
    root = _project(tmp_path, _labels(("one", None)))
    outside = tmp_path / "elsewhere.yaml"
    outside.write_text(_labels(("one", None)), encoding="utf-8")
    result = runner.invoke(
        app,
        ["judge", "label", RUBRIC, "--project", str(root), "--labels", str(outside), "--no-color"],
    )
    assert result.exit_code == 1
    assert "inside the project" in result.output


def test_several_label_files_need_a_rubric_and_none_is_an_error(tmp_path: Path) -> None:
    root = _project(tmp_path, _labels(("one", None)))
    second = root / "calibrations" / "rubrics" / "other"
    second.mkdir(parents=True)
    (root / "rubrics" / "other.yaml").write_text(
        _RUBRIC.replace("rubric: quality", "rubric: other"), encoding="utf-8"
    )
    (second / "labels.yaml").write_text(
        _labels(("one", None)).replace(RUBRIC, "rubrics/other.yaml"), encoding="utf-8"
    )
    many = runner.invoke(app, ["judge", "label", "--project", str(root), "--no-color"])
    assert many.exit_code == 1
    assert "more than one label file" in many.output
    assert LABELS in many.output

    bare = tmp_path / "empty"
    bare.mkdir()
    (bare / "agenttrust.yaml").write_text(_MANIFEST, encoding="utf-8")
    (bare / "rubrics").mkdir()
    (bare / "suites").mkdir()
    (bare / "rubrics" / "quality.yaml").write_text(_RUBRIC, encoding="utf-8")
    (bare / "suites" / "functional.yaml").write_text(_SUITE, encoding="utf-8")
    none = runner.invoke(app, ["judge", "label", "--project", str(bare), "--no-color"])
    assert none.exit_code == 1
    assert "no label file" in none.output


def test_a_warning_is_printed_and_labeling_continues(tmp_path: Path) -> None:
    manifest = _MANIFEST.replace(
        "entrypoint: app.main:run\n", "entrypoint: app.main:run\n  adapter: custom\n"
    )
    root = _project(tmp_path, _labels(("one", "true")), manifest=manifest)
    result = runner.invoke(app, ["judge", "label", RUBRIC, "--project", str(root), "--no-color"])
    assert result.exit_code == 0, result.output
    assert "custom" in result.output
    assert "every example has a verdict" in result.output
