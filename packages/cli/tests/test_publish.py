"""The check a published file passes before the CLI writes it."""

from __future__ import annotations

import io
from pathlib import Path

import pytest
import typer
from rich.console import Console

from agenttrust_cli.publish import PublishCheck, publish_check, refuse_secrets

# Built from parts so this file does not look like a leaked key itself.
_KEY = "sk-proj-" + "Q7v2Lm9XcB4nR8tK1wZ5yH3dF6gJ0pAe"


def _console() -> tuple[Console, io.StringIO]:
    buffer = io.StringIO()
    return Console(file=buffer, no_color=True, width=200), buffer


def test_without_a_project_only_the_built_in_detectors_run() -> None:
    console, _buffer = _console()
    assert publish_check(None, console) == PublishCheck()


def test_a_known_key_format_is_refused_without_a_project(tmp_path: Path) -> None:
    console, buffer = _console()
    with pytest.raises(typer.Exit) as stopped:
        refuse_secrets(PublishCheck(), f"line one\nkey {_KEY}\n", tmp_path / "out.md", console)
    assert stopped.value.exit_code == 2
    printed = buffer.getvalue()
    assert "out.md:2:5: possible secret (secret)" in printed
    assert "was not written" in printed
    assert _KEY not in printed


def test_clean_bytes_pass(tmp_path: Path) -> None:
    console, buffer = _console()
    refuse_secrets(PublishCheck(), b'{"ok": true}\n', tmp_path / "out.json", console)
    assert buffer.getvalue() == ""
