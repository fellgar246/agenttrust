"""``agenttrust scan`` fails a report that still contains a possible secret."""

from __future__ import annotations

import json
from pathlib import Path

import fake_keys
import pytest
from cli_runs import copy_quickstart
from typer.testing import CliRunner

from agenttrust_cli.main import app
from agenttrust_core.redaction.detectors import DetectorWithoutFindError

runner = CliRunner()


def test_a_published_report_fails_with_its_position(tmp_path: Path) -> None:
    report = tmp_path / "benchmarks" / "results" / "report.json"
    report.parent.mkdir(parents=True)
    report.write_text("prefix " + fake_keys.OPENAI + "\n", encoding="utf-8")
    result = runner.invoke(app, ["scan", str(report.parent), "--no-color"])
    assert result.exit_code == 1, result.output
    assert "report.json:1:" in result.output
    assert "possible secret (secret)" in result.output
    assert fake_keys.OPENAI not in result.output


def test_a_clean_file_exits_clean(tmp_path: Path) -> None:
    path = tmp_path / "report.json"
    path.write_text('{"ok": true}\n', encoding="utf-8")
    result = runner.invoke(app, ["scan", str(path), "--format", "json", "--no-color"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.output) == []


def test_scan_reports_a_project_pattern_and_not_its_value(tmp_path: Path) -> None:
    root = copy_quickstart(tmp_path)
    manifest = root / "agenttrust.yaml"
    manifest.write_text(
        manifest.read_text(encoding="utf-8")
        + "\nredaction:\n  patterns:\n    - {name: internal-token, regex: 'itk_[A-Za-z0-9]{8}'}\n",
        encoding="utf-8",
    )
    notes = tmp_path / "notes.txt"
    notes.write_text("token itk_abcdefgh\n", encoding="utf-8")
    result = runner.invoke(app, ["scan", str(notes), "--project", str(root), "--no-color"])
    output = result.output + (result.stderr or "")
    assert result.exit_code == 1, output
    assert "possible secret (internal-token)" in output
    assert "itk_abcdefgh" not in output


def test_scan_with_a_project_finds_its_loaded_secret_by_exact_value(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    loaded = "orchid lantern passphrase"
    monkeypatch.setenv("SUPPORT_TOKEN", loaded)
    root = copy_quickstart(tmp_path)
    manifest = root / "agenttrust.yaml"
    manifest.write_text(
        manifest.read_text(encoding="utf-8").replace(
            "      max_tokens: 2048\n", "      max_tokens: 2048\n      tag: ${SUPPORT_TOKEN}\n", 1
        ),
        encoding="utf-8",
    )
    notes = tmp_path / "notes.json"
    notes.write_text(json.dumps({"note": f"see {loaded}"}) + "\n", encoding="utf-8")
    alone = runner.invoke(app, ["scan", str(notes), "--no-color"])
    assert alone.exit_code == 0, alone.output
    result = runner.invoke(app, ["scan", str(notes), "--project", str(root), "--no-color"])
    output = result.output + (result.stderr or "")
    assert result.exit_code == 1, output
    assert "notes.json:1:15: possible secret (secret)" in output
    assert loaded not in output


def test_a_missing_path_is_an_environment_error(tmp_path: Path) -> None:
    result = runner.invoke(app, ["scan", str(tmp_path / "missing"), "--no-color"])
    output = result.output + (result.stderr or "")
    assert result.exit_code == 2
    assert "no such file" in output


def test_an_unreadable_file_is_an_environment_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "report.json"
    path.write_text("{}\n", encoding="utf-8")

    def unreadable(_path: Path, _rules: object = None, _known: object = None) -> None:
        raise PermissionError(13, "Permission denied", str(path))

    monkeypatch.setattr("agenttrust_cli.commands.scan.scan_path", unreadable)
    result = runner.invoke(app, ["scan", str(path), "--no-color"])
    output = result.output + (result.stderr or "")
    assert result.exit_code == 2
    assert "Permission denied" in output


def test_an_invalid_project_or_an_unusable_detector_exits_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    notes = tmp_path / "notes.txt"
    notes.write_text("hello\n", encoding="utf-8")
    broken = tmp_path / "broken"
    broken.mkdir()
    (broken / "agenttrust.yaml").write_text("version: 1\nproject: [\n", encoding="utf-8")
    invalid = runner.invoke(app, ["scan", str(notes), "--project", str(broken), "--no-color"])
    assert invalid.exit_code == 2, invalid.output

    def unusable(_project: object) -> object:
        raise DetectorWithoutFindError("acme")

    monkeypatch.setattr("agenttrust_cli.publish.redactor_for", unusable)
    root = copy_quickstart(tmp_path)
    result = runner.invoke(app, ["scan", str(notes), "--project", str(root), "--no-color"])
    output = result.output + (result.stderr or "")
    assert result.exit_code == 2, output
    assert "redaction detector 'acme' could not be loaded" in output
