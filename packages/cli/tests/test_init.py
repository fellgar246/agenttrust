"""``agenttrust init``: output, exit codes and the help text."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from typer.testing import CliRunner

from agenttrust_cli.main import app
from agenttrust_cli.messages import text

runner = CliRunner()


def _init(*args: str) -> tuple[int, str]:
    result = runner.invoke(app, ["init", *args], env={"NO_COLOR": "1"})
    return result.exit_code, result.output


def test_init_lists_every_file_and_the_next_steps(tmp_path: Path) -> None:
    code, output = _init(str(tmp_path / "bot"))
    assert code == 0
    lines = output.splitlines()
    assert lines[:9] == [
        "    created  agenttrust.yaml",
        "    created  suites/smoke.yaml",
        "    created  policies/default.yaml",
        "    created  gates/default.yaml",
        "    created  .env.example",
        "    created  my_agent/__init__.py",
        "    created  my_agent/main.py",
        "    created  .gitignore (added .agenttrust/, .env, .env.*, !.env.example)",
        "    created  .pre-commit-config.yaml",
    ]
    assert lines[10] == text("init.next")
    assert lines[-4:] == [
        text("init.next.env"),
        text("init.next.precommit"),
        text("init.next.validate"),
        text("init.next.run"),
    ]
    assert "\x1b[" not in output


def test_init_in_the_current_directory_needs_no_cd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    code, output = _init()
    assert code == 0
    assert (tmp_path / "agenttrust.yaml").is_file()
    assert "cd " not in output


def test_force_overwrites_example_files(tmp_path: Path) -> None:
    (tmp_path / "agenttrust.yaml").write_text("mine\n", encoding="utf-8")
    assert "       kept  agenttrust.yaml" in _init(str(tmp_path))[1]
    assert "overwritten  agenttrust.yaml" in _init(str(tmp_path), "--force")[1]


def test_unusable_precommit_config_exits_1_with_the_entry_to_add(tmp_path: Path) -> None:
    (tmp_path / ".pre-commit-config.yaml").write_text("- not a mapping\n", encoding="utf-8")
    code, output = _init(str(tmp_path))
    assert code == 1
    assert "not updated  .pre-commit-config.yaml" in output
    assert (
        "could not add the secret scanner to .pre-commit-config.yaml: "
        "its top level is not a mapping"
    ) in output
    assert "  - repo: https://github.com/gitleaks/gitleaks" in output


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores file permissions")
def test_unwritable_directory_exits_2(tmp_path: Path) -> None:
    locked = tmp_path / "locked"
    locked.mkdir()
    locked.chmod(0o500)
    try:
        result = runner.invoke(app, ["init", str(locked / "project")], env={"NO_COLOR": "1"})
    finally:
        locked.chmod(0o700)
    assert result.exit_code == 2
    assert "error: cannot write" in result.output
    assert "Permission denied" in result.output


def test_help_mentions_the_secret_scanner() -> None:
    result = runner.invoke(app, ["init", "--help"])
    assert result.exit_code == 0
    assert "pre-commit" in result.output
    assert "--force" in result.output
