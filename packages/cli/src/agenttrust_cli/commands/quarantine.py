"""Refresh the versioned case quarantine from local run history."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from rich.text import Text

from agenttrust_cli.messages import count, examples, text
from agenttrust_cli.output import EXIT_OK, fail, make_console
from agenttrust_cli.projects import open_project, print_issues
from agenttrust_core.config import ResolveMode, ValidateReport
from agenttrust_core.errors import AgentTrustError
from agenttrust_core.harness.quarantine import update_quarantine
from agenttrust_core.store import open_local_store

quarantine_app = typer.Typer(
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_show_locals=False,
)


@quarantine_app.command(
    "update", help=text("quarantine.update.help"), epilog=examples("quarantine.update")
)
def update(
    project: Annotated[
        Path | None, typer.Option("--project", help=text("option.project"), show_default=False)
    ] = None,
    no_color: Annotated[bool, typer.Option("--no-color", help=text("option.no_color"))] = False,
) -> None:
    errors = make_console(no_color=no_color, stderr=True)
    root, result = open_project(project, ResolveMode.LENIENT, errors, allow_missing_quarantine=True)
    loaded = result.project
    if loaded is None:
        print_issues(
            ValidateReport.from_issues(result.issues, files=len(result.files)),
            root,
            errors,
            summary=False,
        )
        raise fail(errors, text("quarantine.invalid"))
    relative = loaded.manifest.quarantine
    if relative is None:
        raise fail(errors, text("quarantine.unconfigured"))
    try:
        state, added, removed = update_quarantine(loaded, open_local_store(root))
    except AgentTrustError as error:
        raise fail(errors, str(error)) from None
    except OSError as error:
        path = error.filename or root / relative
        raise fail(errors, text("error.unwritable", path=path, reason=error.strerror)) from None
    console = make_console(no_color=no_color)
    for entry in added:
        console.print(
            Text(
                text(
                    "quarantine.added",
                    suite=entry.suite,
                    case_id=entry.case_id,
                    first=entry.evidence[0].run_id,
                    last=entry.evidence[-1].run_id,
                )
            )
        )
    for entry in removed:
        console.print(Text(text("quarantine.removed", suite=entry.suite, case_id=entry.case_id)))
    console.print(
        Text(
            text(
                "quarantine.done",
                path=relative,
                total=count("entry", len(state.entries)),
                added=len(added),
                removed=len(removed),
            )
        )
    )
    raise typer.Exit(EXIT_OK)
