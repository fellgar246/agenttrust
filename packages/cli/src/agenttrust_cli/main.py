"""Entry point for the ``agenttrust`` command.

For now it only exposes the command group and ``--version``. User-facing text is English.
"""

from __future__ import annotations

from typing import Annotated

import typer
from rich.console import Console

import agenttrust_core
from agenttrust_cli import __version__

app = typer.Typer(
    name="agenttrust",
    help="Test, attack, evaluate and gate AI agents before production.",
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_show_locals=False,  # never dump local variables (may hold secrets)
)

_console = Console()


def _version_callback(value: bool) -> None:
    if value:
        _console.print(f"agenttrust {__version__} (core {agenttrust_core.__version__})")
        raise typer.Exit


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            help="Show the version and exit.",
            callback=_version_callback,
            is_eager=True,
        ),
    ] = False,
) -> None:
    """AgentTrust command line interface."""
