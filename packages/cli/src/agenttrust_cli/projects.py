"""Finding and loading the project, shared by the commands that read one."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Final

import typer
from rich.console import Console
from rich.text import Text

from agenttrust_adversarial.library import builtin_attacks
from agenttrust_cli.logs import redactor
from agenttrust_cli.messages import count, text
from agenttrust_cli.output import display_path, fail
from agenttrust_core.config import (
    ConfigIssue,
    LoadOptions,
    LoadResult,
    ResolveMode,
    ValidateReport,
    find_project_root,
    load_project,
)
from agenttrust_core.errors import ProjectNotFoundError

__all__ = ["in_ci", "open_project", "print_issues", "resolve_mode"]

_SEVERITY_STYLES: Final = {"error": "bold red", "warning": "bold yellow", "info": "bold blue"}


def in_ci() -> bool:
    return os.environ.get("CI", "").strip().lower() in {"true", "1"}


def resolve_mode(*, strict_env: bool, lenient_env: bool) -> ResolveMode:
    """Strict when asked, or in CI unless ``--lenient-env`` is given."""
    if strict_env and lenient_env:
        raise typer.BadParameter(text("validate.env_conflict"))
    strict = strict_env or (not lenient_env and in_ci())
    return ResolveMode.STRICT if strict else ResolveMode.LENIENT


def open_project(
    start: Path | None,
    mode: ResolveMode,
    errors: Console,
    *,
    allow_missing_quarantine: bool = False,
) -> tuple[Path, LoadResult]:
    """Find the project from ``start`` (default: the current directory) and load it.

    The secrets of a loaded project are added to the CLI redactor. A missing or
    unreadable project ends the command with exit code 2.
    """
    start = start if start is not None else Path.cwd()
    try:
        root = find_project_root(start)
        result = load_project(
            root,
            LoadOptions(
                resolve=mode,
                builtin_attacks=builtin_attacks(),
                allow_missing_quarantine=allow_missing_quarantine,
            ),
        )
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
        # Patterns only take effect on a log line. Entropy, PII and detectors stay
        # off there because a log line is not a payload.
        redactor.use(result.project.manifest.redaction)
    return root, result


def _issue_lines(issue: ConfigIssue, root: Path) -> list[Text]:
    file = display_path(root / issue.file)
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


def print_issues(
    report: ValidateReport, root: Path, console: Console, *, summary: bool = True
) -> None:
    """Every issue like a compiler would, then (with ``summary``) the counts."""
    for issue in report.issues:
        for line in _issue_lines(issue, root):
            console.print(line)
    if not summary:
        return
    if report.issues:
        console.print()
    counts = text(
        "summary",
        errors=count("error", report.summary.errors),
        warnings=count("warning", report.summary.warnings),
        files=count("file", report.summary.files),
    )
    console.print(Text(counts, style="bold green" if report.ok else "bold red"))
