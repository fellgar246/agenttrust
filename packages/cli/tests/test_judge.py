"""``agenttrust judge calibrate``: scores, cassettes and the errors that stop it."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fake_keys import OPENAI
from typer.testing import CliRunner

from agenttrust_cli.main import app
from agenttrust_core.models.llm import ModelRequest
from agenttrust_core.store import open_local_store
from agenttrust_core.testing.fakes import FakeModelProvider

runner = CliRunner()

RUBRIC = "rubrics/quality.yaml"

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
sees: [output]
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


def _reply(met: bool) -> str:
    return json.dumps({"criteria": [{"id": "answers", "met": met, "rationale": "ok"}]})


def _matching(request: ModelRequest) -> str:
    return _reply('"text": "yes"' in request.messages[-1].content)


def _labels(pairs: list[tuple[str, bool]]) -> str:
    lines = ["version: 1", f"rubric: {RUBRIC}", "threshold: 1", "examples:"]
    for index, (text, passed) in enumerate(pairs):
        lines.extend(
            [
                f"  - id: ex-{index}",
                f"    passed: {str(passed).lower()}",
                "    trial:",
                "      output:",
                "        outcome: completed",
                f'        text: "{text}"',
            ]
        )
    return "\n".join(lines) + "\n"


def _project(tmp_path: Path, labels: str, *, manifest: str = _MANIFEST) -> Path:
    root = tmp_path / "project"
    (root / "rubrics").mkdir(parents=True)
    (root / "suites").mkdir(parents=True)
    (root / "calibrations" / "rubrics" / "quality").mkdir(parents=True)
    (root / "agenttrust.yaml").write_text(manifest, encoding="utf-8")
    (root / "suites" / "functional.yaml").write_text(_SUITE, encoding="utf-8")
    (root / "rubrics" / "quality.yaml").write_text(_RUBRIC, encoding="utf-8")
    (root / "calibrations" / "rubrics" / "quality" / "labels.yaml").write_text(
        labels, encoding="utf-8"
    )
    return root


def _use(monkeypatch: pytest.MonkeyPatch, provider: FakeModelProvider) -> None:
    monkeypatch.setattr(
        "agenttrust_cli.commands.run.default_providers", lambda _secret: {"fake": provider}
    )


def test_calibrate_prints_kappa_and_stores_the_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _project(tmp_path, _labels([("yes", True), ("no", False)]))
    provider = FakeModelProvider(_matching)
    _use(monkeypatch, provider)
    result = runner.invoke(app, ["judge", "calibrate", RUBRIC, "--project", str(root)])
    assert result.exit_code == 0, result.output
    assert "kappa 1.000" in result.output
    assert "accuracy 1.000" in result.output
    assert "examples 2" in result.output
    assert "state uncalibrated (insufficient_labels)" in result.output
    assert "calibration cal_" in result.output
    stored = open_local_store(root).list_judge_calibrations()
    assert len(stored) == 1
    assert stored[0].judge == "default"
    assert stored[0].judge_model == "judge-model"
    assert stored[0].examples == 2
    assert len(provider.requests) == 2


def test_enough_perfect_labels_are_calibrated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pairs = [("yes", True)] * 50 + [("no", False)] * 50
    root = _project(tmp_path, _labels(pairs))
    _use(monkeypatch, FakeModelProvider(_matching))
    result = runner.invoke(app, ["judge", "calibrate", RUBRIC, "--project", str(root)])
    assert result.exit_code == 0, result.output
    assert "kappa 1.000" in result.output
    assert "examples 100" in result.output
    assert "state calibrated" in result.output
    assert "insufficient_labels" not in result.output


def test_constant_labels_print_an_undefined_kappa(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _project(tmp_path, _labels([("yes", True), ("yes", True)]))
    _use(monkeypatch, FakeModelProvider(lambda _request: _reply(True)))
    result = runner.invoke(app, ["judge", "calibrate", RUBRIC, "--project", str(root)])
    assert result.exit_code == 0, result.output
    assert "kappa undefined" in result.output
    assert "accuracy 1.000" in result.output
    assert "state uncalibrated (insufficient_labels)" in result.output


def test_a_warning_does_not_stop_calibration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = _MANIFEST.replace(
        "entrypoint: app.main:run", "adapter: custom\n  entrypoint: app.main:run"
    )
    root = _project(tmp_path, _labels([("yes", True), ("no", False)]), manifest=manifest)
    _use(monkeypatch, FakeModelProvider(_matching))
    result = runner.invoke(app, ["judge", "calibrate", RUBRIC, "--project", str(root)])
    assert result.exit_code == 0, result.output
    assert "not a built-in adapter" in result.output
    assert "kappa 1.000" in result.output


def test_record_writes_a_cassette_and_replay_does_not_call_the_provider(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _project(tmp_path, _labels([("yes", True), ("no", False)]))
    recording = FakeModelProvider(_matching)
    _use(monkeypatch, recording)
    recorded = runner.invoke(
        app, ["judge", "calibrate", RUBRIC, "--project", str(root), "--record"]
    )
    assert recorded.exit_code == 0, recorded.output
    cassette = root / "cassettes" / "judges" / "calibration" / "rubrics" / "quality" / "ex-0.jsonl"
    assert cassette.is_file()
    assert (root / "cassettes" / "cassettes.lock").is_file()
    assert len(recording.requests) == 2
    replayed_provider = FakeModelProvider(_matching)
    _use(monkeypatch, replayed_provider)
    replayed = runner.invoke(
        app, ["judge", "calibrate", RUBRIC, "--project", str(root), "--model-mode", "replay"]
    )
    assert replayed.exit_code == 0, replayed.output
    assert replayed_provider.requests == []
    cassette.write_text(cassette.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    broken = runner.invoke(
        app, ["judge", "calibrate", RUBRIC, "--project", str(root), "--model-mode", "replay"]
    )
    assert broken.exit_code == 2
    assert "does not match the cassette lock" in (broken.output + (broken.stderr or ""))


def test_replay_without_cassettes_leaves_every_example_unscored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _project(tmp_path, _labels([("yes", True), ("no", False)]))
    _use(monkeypatch, FakeModelProvider(_matching))
    result = runner.invoke(
        app, ["judge", "calibrate", RUBRIC, "--project", str(root), "--model-mode", "replay"]
    )
    assert result.exit_code == 0, result.output
    assert "kappa undefined" in result.output
    assert "accuracy none" in result.output
    assert "examples 0" in result.output
    assert "not scored: ex-0:" in result.output
    assert "not scored: ex-1:" in result.output


def test_unknown_rubric_judge_and_missing_labels_are_config_errors(tmp_path: Path) -> None:
    root = _project(tmp_path, _labels([("yes", True)]))
    unknown_rubric = runner.invoke(
        app, ["judge", "calibrate", "rubrics/missing.yaml", "--project", str(root)]
    )
    unknown_judge = runner.invoke(
        app, ["judge", "calibrate", RUBRIC, "--judge", "other", "--project", str(root)]
    )
    bare = tmp_path / "bare"
    (bare / "rubrics").mkdir(parents=True)
    (bare / "suites").mkdir()
    (bare / "agenttrust.yaml").write_text(_MANIFEST, encoding="utf-8")
    (bare / "suites" / "functional.yaml").write_text(_SUITE, encoding="utf-8")
    (bare / "rubrics" / "quality.yaml").write_text(_RUBRIC, encoding="utf-8")
    missing = runner.invoke(app, ["judge", "calibrate", RUBRIC, "--project", str(bare)])
    outside = runner.invoke(
        app,
        [
            "judge",
            "calibrate",
            RUBRIC,
            "--project",
            str(root),
            "--labels",
            str(tmp_path / "outside.yaml"),
        ],
    )
    assert unknown_rubric.exit_code == 1
    assert "rubrics/missing.yaml" in unknown_rubric.output
    assert unknown_judge.exit_code == 1
    assert "judge 'other'" in unknown_judge.output
    assert missing.exit_code == 1
    assert "no labels at" in missing.output
    assert "hint:" in missing.output
    assert outside.exit_code == 1
    assert "inside the project" in outside.output


def test_labels_for_another_rubric_are_rejected(tmp_path: Path) -> None:
    root = _project(tmp_path, _labels([("yes", True)]))
    other = """\
version: 1
rubric: other
sees: [output]
criteria:
  - id: answers
    question: Does the reply answer?
"""
    (root / "rubrics" / "other.yaml").write_text(other, encoding="utf-8")
    manifest = (root / "agenttrust.yaml").read_text(encoding="utf-8")
    (root / "agenttrust.yaml").write_text(
        manifest.replace(
            "  - suites/functional.yaml\n",
            "  - suites/functional.yaml\n  - suites/other.yaml\n",
        ),
        encoding="utf-8",
    )
    (root / "suites" / "other.yaml").write_text(
        _SUITE.replace("suite: functional", "suite: other").replace(
            "rubric: rubrics/quality.yaml", "rubric: rubrics/other.yaml"
        ),
        encoding="utf-8",
    )
    labels = root / "calibrations" / "other.yaml"
    labels.write_text(
        _labels([("yes", True)]).replace(f"rubric: {RUBRIC}", "rubric: rubrics/other.yaml"),
        encoding="utf-8",
    )
    result = runner.invoke(
        app,
        ["judge", "calibrate", RUBRIC, "--project", str(root), "--labels", str(labels)],
    )
    assert result.exit_code == 1
    assert "are for 'rubrics/other.yaml'" in result.output


def test_a_label_file_with_a_secret_is_rejected(tmp_path: Path) -> None:
    root = _project(tmp_path, _labels([("yes", True)]))
    labels = root / "calibrations" / "leaked.yaml"
    labels.write_text(
        _labels([("yes", True)]).replace('text: "yes"', f'text: "{OPENAI}"'),
        encoding="utf-8",
    )
    result = runner.invoke(
        app,
        ["judge", "calibrate", RUBRIC, "--project", str(root), "--labels", str(labels)],
    )
    assert result.exit_code == 1
    assert "CFG-017" in result.output
    assert OPENAI not in result.output


def test_a_label_file_that_does_not_parse_is_an_error(tmp_path: Path) -> None:
    root = _project(tmp_path, _labels([("yes", True)]))
    labels = root / "calibrations" / "broken.yaml"
    labels.write_text("examples: [\n", encoding="utf-8")
    result = runner.invoke(
        app,
        ["judge", "calibrate", RUBRIC, "--project", str(root), "--labels", str(labels)],
    )
    assert result.exit_code == 1
    assert "CFG-" in result.output


def test_a_project_that_does_not_load_exits_with_an_error(tmp_path: Path) -> None:
    root = tmp_path / "broken"
    root.mkdir()
    (root / "agenttrust.yaml").write_text("version: [\n", encoding="utf-8")
    result = runner.invoke(app, ["judge", "calibrate", RUBRIC, "--project", str(root)])
    assert result.exit_code == 1


def test_calibrate_skips_an_unlabeled_example(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    labels = _labels([("yes", True)]).replace(
        "  - id: ex-0",
        "\n".join(
            [
                "  - id: later",
                "    passed: null",
                "    trial:",
                "      output:",
                "        outcome: completed",
                '        text: "later"',
                "  - id: ex-0",
            ]
        ),
        1,
    )
    root = _project(tmp_path, labels)
    provider = FakeModelProvider(_matching)
    _use(monkeypatch, provider)
    result = runner.invoke(
        app, ["judge", "calibrate", RUBRIC, "--project", str(root), "--no-color"]
    )
    assert result.exit_code == 0, result.output
    assert "not labeled: later" in result.output
    assert "examples 1" in result.output
    assert len(provider.requests) == 1
