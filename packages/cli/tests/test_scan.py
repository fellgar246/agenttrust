"""``agenttrust scan`` fails a report that still contains a possible secret."""

from __future__ import annotations

import json
from pathlib import Path

import fake_keys
import pytest
from typer.testing import CliRunner

from agenttrust_cli.main import app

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

    def unreadable(_path: Path) -> None:
        raise PermissionError(13, "Permission denied", str(path))

    monkeypatch.setattr("agenttrust_cli.commands.scan.scan_path", unreadable)
    result = runner.invoke(app, ["scan", str(path), "--no-color"])
    output = result.output + (result.stderr or "")
    assert result.exit_code == 2
    assert "Permission denied" in output
