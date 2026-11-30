"""``agenttrust init``: create a project that keeps secrets and results out of git."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Final

import typer
from rich.text import Text

from agenttrust_cli.messages import text
from agenttrust_cli.output import (
    EXIT_ERRORS,
    EXIT_OK,
    display_path,
    fail,
    make_console,
)
from agenttrust_core.scaffold import (
    GITLEAKS_REPO,
    GITLEAKS_REV,
    GITLEAKS_VERSION,
    InitAction,
    InitStep,
    init_project,
)

__all__ = ["init"]

_STYLES: Final = {
    InitAction.CREATED: "green",
    InitAction.OVERWRITTEN: "yellow",
    InitAction.UPDATED: "green",
    InitAction.KEPT: "dim",
    InitAction.UNCHANGED: "dim",
    InitAction.INVALID: "bold red",
}
_ACTION_WIDTH: Final = max(len(text(f"init.action.{action}")) for action in InitAction)
_GITLEAKS_SNIPPET: Final = (
    f"  - repo: {GITLEAKS_REPO}\n"
    f"    rev: {GITLEAKS_REV} # {GITLEAKS_VERSION}\n"
    "    hooks:\n"
    "      - id: gitleaks"
)


def _step_line(step: InitStep) -> Text:
    action = text(f"init.action.{step.action}").rjust(_ACTION_WIDTH)
    line = Text.assemble((action, _STYLES[step.action]), "  ", step.path)
    if step.added:
        line.append(text("init.added", rules=", ".join(step.added)), style="dim")
    return line


def init(
    directory: Annotated[
        Path | None,
        typer.Argument(help=text("init.directory"), show_default=False),
    ] = None,
    force: Annotated[bool, typer.Option("--force", help=text("option.force"))] = False,
    no_color: Annotated[bool, typer.Option("--no-color", help=text("option.no_color"))] = False,
) -> None:
    out = make_console(no_color=no_color)
    target = directory if directory is not None else Path.cwd()
    try:
        result = init_project(target, force=force)
    except OSError as error:
        path = error.filename or target
        raise fail(
            make_console(no_color=no_color, stderr=True),
            text("error.unwritable", path=path, reason=error.strerror),
        ) from None

    for step in result.steps:
        out.print(_step_line(step))
        if step.action is InitAction.INVALID:
            out.print(Text(text("init.invalid", path=step.path, reason=step.reason), "bold red"))
            out.print(Text(text("init.invalid.hint", path=step.path), style="cyan"))
            out.print(Text(_GITLEAKS_SNIPPET, style="cyan"))

    out.print()
    out.print(Text(text("init.next"), style="bold"))
    shown = display_path(result.directory)
    if shown != ".":
        out.print(text("init.next.cd", path=shown))
    out.print(text("init.next.env"))
    out.print(text("init.next.precommit"))
    out.print(text("init.next.validate"))
    out.print(text("init.next.run"))
    raise typer.Exit(EXIT_OK if result.scanner_configured else EXIT_ERRORS)
