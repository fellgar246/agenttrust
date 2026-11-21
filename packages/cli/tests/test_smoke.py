"""Smoke tests for the agenttrust CLI skeleton."""

from __future__ import annotations

from typer.testing import CliRunner

import agenttrust_core
from agenttrust_cli import __version__
from agenttrust_cli.main import app

runner = CliRunner()


def test_help_lists_program_description() -> None:
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "Test, attack, evaluate and gate AI agents" in result.output


def test_no_args_shows_help() -> None:
    result = runner.invoke(app, [])
    assert "Usage" in result.output


def test_version_shows_cli_and_core_versions() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert f"agenttrust {__version__}" in result.output
    assert f"core {agenttrust_core.__version__}" in result.output


def test_module_entry_point_exposes_the_app() -> None:
    import agenttrust_cli.__main__ as entry

    assert entry.app is app
