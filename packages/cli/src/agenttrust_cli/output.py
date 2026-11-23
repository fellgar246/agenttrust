"""Console output shared by the commands: consoles, paths and environment errors."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Final

import typer
from rich.console import Console
from rich.text import Text

from agenttrust_cli.messages import text

__all__ = [
    "EXIT_ENVIRONMENT",
    "EXIT_ERRORS",
    "EXIT_OK",
    "display_path",
    "fail",
    "make_console",
]

EXIT_OK: Final = 0
EXIT_ERRORS: Final = 1
EXIT_ENVIRONMENT: Final = 2


def make_console(*, no_color: bool, stderr: bool = False) -> Console:
    plain = no_color or bool(os.environ.get("NO_COLOR"))
    # color_system=None drops every ANSI code (bold too), not only colors.
    return Console(
        stderr=stderr, highlight=False, color_system=None if plain else "auto", soft_wrap=True
    )


def display_path(path: Path) -> str:
    """Relative to the current directory when inside it (so editors can open it), else absolute."""
    resolved = path.resolve()
    try:
        return resolved.relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return str(resolved)


def fail(console: Console, message: str, hint: str | None = None) -> typer.Exit:
    """Print an environment error and return the exit (code 2) to raise."""
    console.print(Text.assemble((text("error.prefix"), "bold red"), message))
    if hint:
        console.print(Text(hint, style="cyan"))
    return typer.Exit(EXIT_ENVIRONMENT)
