"""``agenttrust validate``: check a project's configuration like a compiler would."""

from __future__ import annotations

import os
import sys
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Final

import typer
from rich.console import Console
from rich.text import Text

from agenttrust_cli.logs import redactor
from agenttrust_cli.messages import count, text
from agenttrust_cli.output import (
    EXIT_ERRORS,
    EXIT_OK,
    display_path,
    fail,
    make_console,
)
from agenttrust_core.config import (
    ConfigIssue,
    LoadOptions,
    ResolveMode,
    ValidateReport,
    find_project_root,
    load_project,
)
from agenttrust_core.errors import ProjectNotFoundError

__all__ = ["OutputFormat", "validate"]

_SEVERITY_STYLES: Final = {"error": "bold red", "warning": "bold yellow", "info": "bold blue"}


class OutputFormat(StrEnum):
    TEXT = "text"
    JSON = "json"


def _in_ci() -> bool:
    return os.environ.get("CI", "").strip().lower() in {"true", "1"}


def _display_path(root: Path, file: str) -> str:
    return display_path(root / file)


def _issue_lines(issue: ConfigIssue, root: Path) -> list[Text]:
    file = _display_path(root, issue.file)
    if issue.line is not None:
        location = text("issue.location", file=file, line=issue.line, column=issue.column or 1)
    else:
        location = text("issue.file", file=file)
    lines = [
        Text.assemble(
            location,
            (text(f"severity.{issue.severity}"), _SEVERITY_STYLES[issue.severity]),
            (f"[{issue.code}]", "dim"),
            " ",
            issue.message,
        )
    ]
    if issue.suggestion:
        lines.append(Text(text("issue.hint", suggestion=issue.suggestion), style="cyan"))
    return lines


def _print_text(report: ValidateReport, root: Path, console: Console) -> None:
    for issue in report.issues:
        for line in _issue_lines(issue, root):
            console.print(line)
    if report.issues:
        console.print()
    summary = text(
        "summary",
        errors=count("error", report.summary.errors),
        warnings=count("warning", report.summary.warnings),
        files=count("file", report.summary.files),
    )
    console.print(Text(summary, style="bold green" if report.ok else "bold red"))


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
    if strict_env and lenient_env:
        raise typer.BadParameter(text("validate.env_conflict"))
    strict = strict_env or (not lenient_env and _in_ci())
    mode = ResolveMode.STRICT if strict else ResolveMode.LENIENT
    errors = make_console(no_color=no_color, stderr=True)
    start = project if project is not None else Path.cwd()

    try:
        root = find_project_root(start)
        result = load_project(root, LoadOptions(resolve=mode))
    except ProjectNotFoundError:
        raise fail(
            errors,
            text("error.project_not_found", path=start),
            text("error.project_not_found.hint"),
        ) from None
    except OSError as error:
        path = error.filename or start
        raise fail(errors, text("error.unreadable", path=path, reason=error.strerror)) from None

    if result.project is not None:
        redactor.add(*result.project.secrets.values())
    report = ValidateReport.from_issues(result.issues, files=len(result.files))
    if output_format is OutputFormat.JSON:
        sys.stdout.write(report.model_dump_json(indent=2) + "\n")
    else:
        _print_text(report, root, make_console(no_color=no_color))
    raise typer.Exit(EXIT_OK if report.ok else EXIT_ERRORS)
