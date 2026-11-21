"""The installed ``agenttrust`` command on the quickstart example, as a user runs it."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

REPO = Path(__file__).resolve().parents[2]
QUICKSTART = REPO / "examples" / "quickstart"
REPORT_SCHEMA = REPO / "schemas" / "domain" / "validate-report.v1.schema.json"


def _command() -> list[str]:
    installed = shutil.which("agenttrust", path=str(Path(sys.executable).parent))
    return [installed] if installed else [sys.executable, "-m", "agenttrust_cli"]


def _run(*args: str, cwd: Path = REPO) -> subprocess.CompletedProcess[str]:
    env = {
        key: value
        for key, value in os.environ.items()
        if key not in {"CI", "NO_COLOR", "FORCE_COLOR", "AGENT_MODEL", "JUDGE_MODEL", "BUDGET_USD"}
    }
    return subprocess.run(
        [*_command(), *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )


@pytest.fixture
def broken_copy(tmp_path: Path) -> Path:
    project = Path(shutil.copytree(QUICKSTART, tmp_path / "quickstart"))
    manifest = project / "agenttrust.yaml"
    manifest.write_text(
        manifest.read_text(encoding="utf-8").replace("\nagent:\n", "\nagnet:\n"), encoding="utf-8"
    )
    return project


def test_validate_quickstart_succeeds() -> None:
    result = _run("validate", "--project", "examples/quickstart")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "0 errors" in result.stdout


def test_validate_cli_text_output_and_exit_code_1(broken_copy: Path) -> None:
    result = _run("validate", "--project", "quickstart", cwd=broken_copy.parent)
    assert result.returncode == 1
    assert (
        "quickstart/agenttrust.yaml:5:1: error[CFG-003] unknown field 'agnet' at top level"
        in result.stdout
    )
    assert "hint: did you mean 'agent'?" in result.stdout
    assert "\x1b" not in result.stdout  # not a terminal: no ANSI codes


def test_validate_cli_json_output_matches_schema(broken_copy: Path) -> None:
    result = _run("validate", "--project", str(broken_copy), "--format", "json")
    assert result.returncode == 1
    report = json.loads(result.stdout)
    Draft202012Validator(json.loads(REPORT_SCHEMA.read_text(encoding="utf-8"))).validate(report)
    assert report["summary"] == {"errors": 2, "warnings": 0, "files": 4}


def test_validate_outside_a_project_exits_2(tmp_path: Path) -> None:
    result = _run("validate", cwd=tmp_path)
    assert result.returncode == 2
    assert "no agenttrust.yaml found" in result.stderr


def test_module_entry_point() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "agenttrust_cli", "--version"],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert result.returncode == 0
    assert result.stdout.startswith("agenttrust ")
