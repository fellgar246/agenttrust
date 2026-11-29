"""``agenttrust gc``: delete local runs older than a retention window."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import typer

from agenttrust_cli.messages import text
from agenttrust_cli.output import EXIT_OK, fail, make_console
from agenttrust_cli.projects import open_project
from agenttrust_core.config import ResolveMode
from agenttrust_core.errors import CorruptRecordError
from agenttrust_core.store import open_local_store
from agenttrust_core.store.gc import gc_runs
from agenttrust_core.store.layout import store_root

__all__ = ["gc"]


def gc(
    older_than: Annotated[
        int | None,
        typer.Option("--older-than", min=1, help=text("gc.older_than"), show_default=False),
    ] = None,
    project: Annotated[
        Path | None, typer.Option("--project", help=text("option.project"), show_default=False)
    ] = None,
    no_color: Annotated[bool, typer.Option("--no-color", help=text("option.no_color"))] = False,
) -> None:
    errors = make_console(no_color=no_color, stderr=True)
    root, result = open_project(project, ResolveMode.LENIENT, errors)
    days = older_than
    if days is None:
        loaded = result.project
        days = None if loaded is None else loaded.manifest.retention_days
    if days is None:
        raise fail(errors, text("gc.no_window"))
    console = make_console(no_color=no_color)
    directory = store_root(root)
    if not directory.is_dir():
        console.print(text("gc.none", days=days))
        raise typer.Exit(EXIT_OK)
    try:
        collected = gc_runs(open_local_store(root), days=days, now=datetime.now(UTC))
    except CorruptRecordError as error:
        raise fail(errors, str(error)) from None
    except OSError as error:
        path = error.filename or directory
        raise fail(errors, text("error.unreadable", path=path, reason=error.strerror)) from None
    if not collected.deleted and not collected.kept_tagged:
        console.print(text("gc.none", days=days))
    for run_id in collected.deleted:
        console.print(text("gc.deleted", run_id=run_id))
    for run_id, tag in collected.kept_tagged:
        console.print(text("gc.kept_tagged", run_id=run_id, tag=tag))
    raise typer.Exit(EXIT_OK)
