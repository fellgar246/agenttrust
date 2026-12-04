"""``agenttrust runs list``: stored runs, newest first, with the status a reader sees."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer

from agenttrust_cli.messages import text
from agenttrust_cli.output import EXIT_OK, display_path, fail, make_console
from agenttrust_cli.projects import open_project
from agenttrust_core.config import ResolveMode
from agenttrust_core.models.enums import RunStatus
from agenttrust_core.store import CORRUPT, RunFilter, RunSummary, open_local_store
from agenttrust_core.store.layout import store_root

__all__ = ["runs_app"]

runs_app = typer.Typer(
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_show_locals=False,
)


class OutputFormat(StrEnum):
    TEXT = "text"
    JSON = "json"


def _age(delta: timedelta) -> str:
    seconds = max(0, int(delta.total_seconds()))
    if seconds < 60:
        count, unit = seconds, "s"
    elif seconds < 3600:
        count, unit = seconds // 60, "min"
    elif seconds < 48 * 3600:
        count, unit = seconds // 3600, "h"
    else:
        count, unit = seconds // 86400, "d"
    return f"{count} {unit}"


def _trials(summary: RunSummary) -> str:
    total = 0 if summary.counts is None else summary.counts.total
    if summary.planned_trials is None:
        return str(total)
    return f"{total}/{summary.planned_trials}"


def _cost(summary: RunSummary) -> str:
    if summary.cost is None:
        return ""
    return f"${summary.cost.usd:.2f}"


def _started(summary: RunSummary) -> str:
    if summary.started_at is None:
        return ""
    return summary.started_at.strftime("%Y-%m-%d %H:%M")


def _agent(summary: RunSummary) -> str:
    return " ".join(part for part in (summary.agent_id, summary.agent_version_id) if part)


def _row(summary: RunSummary, now: datetime) -> str:
    if summary.status == CORRUPT:
        problem = summary.problem or "unreadable"
        return f"{summary.run_id}  corrupt  {problem}"
    trigger = summary.trigger.value if summary.trigger is not None else ""
    line = (
        f"{summary.run_id}  {summary.status.value}  {_agent(summary)}  {trigger}  "
        f"{_started(summary)}  {_trials(summary)}  {_cost(summary)}"
    )
    last = summary.heartbeat_at or summary.started_at
    if summary.status is RunStatus.INTERRUPTED and last is not None:
        line += "  " + text("runs.last_beat", age=_age(now - last))
    return line


@runs_app.command("list", help=text("runs.list.help"))
def list_runs(
    status: Annotated[
        list[RunStatus] | None,
        typer.Option("--status", help=text("runs.status"), show_default=False),
    ] = None,
    limit: Annotated[int, typer.Option("--limit", min=1, help=text("runs.limit"))] = 20,
    project: Annotated[
        Path | None, typer.Option("--project", help=text("option.project"), show_default=False)
    ] = None,
    output_format: Annotated[
        OutputFormat, typer.Option("--format", help=text("runs.format"))
    ] = OutputFormat.TEXT,
    no_color: Annotated[bool, typer.Option("--no-color", help=text("option.no_color"))] = False,
) -> None:
    errors = make_console(no_color=no_color, stderr=True)
    root, _result = open_project(project, ResolveMode.LENIENT, errors)
    console = make_console(no_color=no_color)
    directory = store_root(root)
    if not directory.is_dir():
        console.print(text("runs.none", path=display_path(directory)))
        raise typer.Exit(EXIT_OK)
    moment = datetime.now(UTC)
    try:
        summaries = open_local_store(root, clock=lambda: moment).list_runs(
            RunFilter(status=frozenset(status)) if status else None,
            limit=limit,
        )
    except OSError as error:
        path = error.filename or directory
        raise fail(errors, text("error.unreadable", path=path, reason=error.strerror)) from None
    if not summaries:
        console.print(text("runs.none", path=display_path(directory)))
        raise typer.Exit(EXIT_OK)
    if output_format is OutputFormat.JSON:
        rows = [summary.model_dump(mode="json") for summary in summaries]
        console.print(json.dumps(rows, indent=2))
    else:
        for summary in summaries:
            console.print(_row(summary, moment))
    raise typer.Exit(EXIT_OK)
