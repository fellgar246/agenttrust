"""``agenttrust cassettes``: the lock over recorded model and tool calls."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from agenttrust_cli.messages import examples, text
from agenttrust_cli.output import EXIT_OK, display_path, fail, make_console
from agenttrust_cli.projects import open_project, print_issues
from agenttrust_core.config import ResolveMode, ValidateReport
from agenttrust_core.errors import CassetteError
from agenttrust_core.llm.lock import lock_cassettes

__all__ = ["cassettes_app", "lock"]

cassettes_app = typer.Typer(
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_show_locals=False,
)


@cassettes_app.command("lock", help=text("cassettes.lock.help"), epilog=examples("cassettes.lock"))
def lock(
    project: Annotated[
        Path | None, typer.Option("--project", help=text("option.project"), show_default=False)
    ] = None,
    no_color: Annotated[bool, typer.Option("--no-color", help=text("option.no_color"))] = False,
) -> None:
    """Write ``cassettes.lock`` from the cassettes on disk.

    Each cassette is validated first. An invalid one is refused and the lock is left
    unchanged. This adopts cassettes recorded before the lock existed.
    """
    errors = make_console(no_color=no_color, stderr=True)
    root, result = open_project(project, ResolveMode.LENIENT, errors)
    issues = ValidateReport.from_issues(result.issues, files=len(result.files))
    if result.project is None:
        print_issues(issues, root, errors)
        raise fail(errors, text("run.config_errors"))
    loaded = result.project
    directory = loaded.root / loaded.manifest.defaults.cassettes
    if not directory.is_dir():
        raise fail(errors, text("cassettes.lock.missing", path=display_path(directory)))
    try:
        path = lock_cassettes(directory)
    except CassetteError as error:
        raise fail(errors, text("cassettes.lock.invalid", reason=error)) from None
    except OSError as error:
        where = error.filename or directory
        raise fail(errors, text("error.unwritable", path=where, reason=error.strerror)) from None
    console = make_console(no_color=no_color)
    console.print(text("cassettes.lock.written", path=display_path(path)))
    raise typer.Exit(EXIT_OK)
