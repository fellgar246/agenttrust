"""``agenttrust validate``: check a project's configuration like a compiler would."""

from __future__ import annotations

import sys
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer

from agenttrust_cli.messages import text
from agenttrust_cli.output import EXIT_ERRORS, EXIT_OK, make_console
from agenttrust_cli.projects import open_project, print_issues, resolve_mode
from agenttrust_core.config import ValidateReport

__all__ = ["OutputFormat", "validate"]


class OutputFormat(StrEnum):
    TEXT = "text"
    JSON = "json"


def validate(
    project: Annotated[
        Path | None, typer.Option("--project", help=text("option.project"), show_default=False)
    ] = None,
    output_format: Annotated[
        OutputFormat, typer.Option("--format", help=text("option.format"))
    ] = OutputFormat.TEXT,
    strict_env: Annotated[
        bool, typer.Option("--strict-env", help=text("option.strict_env"))
    ] = False,
    lenient_env: Annotated[
        bool, typer.Option("--lenient-env", help=text("option.lenient_env"))
    ] = False,
    no_color: Annotated[bool, typer.Option("--no-color", help=text("option.no_color"))] = False,
) -> None:
    mode = resolve_mode(strict_env=strict_env, lenient_env=lenient_env)
    root, result = open_project(project, mode, make_console(no_color=no_color, stderr=True))
    report = ValidateReport.from_issues(result.issues, files=len(result.files))
    if output_format is OutputFormat.JSON:
        sys.stdout.write(report.model_dump_json(indent=2) + "\n")
    else:
        print_issues(report, root, make_console(no_color=no_color))
    raise typer.Exit(EXIT_OK if report.ok else EXIT_ERRORS)
