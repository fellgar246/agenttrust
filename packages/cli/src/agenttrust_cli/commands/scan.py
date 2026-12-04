"""``agenttrust scan``: refuse a path that still contains a possible secret."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from agenttrust_cli.commands.validate import OutputFormat
from agenttrust_cli.messages import text
from agenttrust_cli.output import (
    EXIT_ENVIRONMENT,
    EXIT_ERRORS,
    EXIT_OK,
    display_path,
    fail,
    make_console,
)
from agenttrust_cli.projects import open_project, print_issues
from agenttrust_core.config import ResolveMode, ValidateReport, find_project_root
from agenttrust_core.errors import ProjectNotFoundError
from agenttrust_core.redaction import redactor_for
from agenttrust_core.redaction.detectors import (
    DetectorNotInstalledError,
    DetectorWithoutFindError,
)
from agenttrust_core.redaction.layered import RedactionRules
from agenttrust_core.redaction.scan import scan_path

__all__ = ["scan"]


def scan(
    path: Annotated[Path, typer.Argument(help=text("scan.path"), metavar="PATH")],
    project: Annotated[
        Path | None, typer.Option("--project", help=text("option.project"), show_default=False)
    ] = None,
    output_format: Annotated[
        OutputFormat, typer.Option("--format", help=text("option.format"))
    ] = OutputFormat.TEXT,
    no_color: Annotated[bool, typer.Option("--no-color", help=text("option.no_color"))] = False,
) -> None:
    errors = make_console(no_color=no_color, stderr=True)
    if not path.exists():
        raise fail(errors, text("scan.missing", path=display_path(path)))
    try:
        hits = scan_path(path, _rules(project, errors))
    except OSError as error:
        where = error.filename or path
        raise fail(errors, text("error.unreadable", path=where, reason=error.strerror)) from None
    if output_format is OutputFormat.JSON:
        payload = [
            {"path": hit.path, "line": hit.line, "column": hit.column, "kind": hit.kind}
            for hit in hits
        ]
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    else:
        console = make_console(no_color=no_color)
        for hit in hits:
            console.print(
                text(
                    "scan.hit",
                    path=hit.path,
                    line=hit.line,
                    column=hit.column,
                    kind=hit.kind,
                )
            )
    raise typer.Exit(EXIT_ERRORS if hits else EXIT_OK)


def _rules(project: Path | None, errors: Console) -> RedactionRules | None:
    """The project's redaction, or ``None`` when this directory is not a project.

    ``--project`` is required to be a project. The current directory is used when it
    has an ``agenttrust.yaml`` and the flag was omitted.
    """
    start = project
    if start is None:
        try:
            start = find_project_root(Path.cwd())
        except ProjectNotFoundError:
            return None
    root, result = open_project(start, ResolveMode.LENIENT, errors)
    if result.project is None:
        print_issues(
            ValidateReport.from_issues(result.issues, files=len(result.files)), root, errors
        )
        raise typer.Exit(EXIT_ENVIRONMENT)
    try:
        return redactor_for(result.project).rules
    except (DetectorNotInstalledError, DetectorWithoutFindError) as error:
        raise fail(errors, text("traces.detector", name=error.name)) from None
