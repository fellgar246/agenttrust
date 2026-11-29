"""``agenttrust scan``: refuse a path that still contains a possible secret."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Annotated

import typer

from agenttrust_cli.commands.validate import OutputFormat
from agenttrust_cli.messages import text
from agenttrust_cli.output import EXIT_ERRORS, EXIT_OK, display_path, fail, make_console
from agenttrust_core.redaction.scan import scan_path

__all__ = ["scan"]


def scan(
    path: Annotated[Path, typer.Argument(help=text("scan.path"), metavar="PATH")],
    output_format: Annotated[
        OutputFormat, typer.Option("--format", help=text("option.format"))
    ] = OutputFormat.TEXT,
    no_color: Annotated[bool, typer.Option("--no-color", help=text("option.no_color"))] = False,
) -> None:
    errors = make_console(no_color=no_color, stderr=True)
    if not path.exists():
        raise fail(errors, text("scan.missing", path=display_path(path)))
    try:
        hits = scan_path(path)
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
