"""``agenttrust drift``: compare the latest scheduled run with the one before it."""

from __future__ import annotations

import sys
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from pydantic import ValidationError
from rich.console import Console

from agenttrust_cli.messages import text
from agenttrust_cli.output import EXIT_OK, display_path, fail, make_console
from agenttrust_cli.projects import open_project
from agenttrust_core.config import ResolveMode
from agenttrust_core.errors import (
    CompareError,
    CorruptRecordError,
    InvalidObjectKeyError,
    RunNotFoundError,
    TagNotFoundError,
)
from agenttrust_core.experiments import CompareOptions, detect_drift, resolve_run_ref
from agenttrust_core.experiments.drift import DriftChange, DriftReport
from agenttrust_core.stats import DEFAULT_CONFIDENCE
from agenttrust_core.store import open_local_store
from agenttrust_core.store.layout import store_root

__all__ = ["drift"]


class OutputFormat(StrEnum):
    TEXT = "text"
    JSON = "json"


def drift(
    earlier: Annotated[
        str | None,
        typer.Option("--earlier", help=text("drift.earlier"), show_default=False),
    ] = None,
    later: Annotated[
        str | None,
        typer.Option("--later", help=text("drift.later"), show_default=False),
    ] = None,
    output_format: Annotated[
        OutputFormat, typer.Option("--format", help=text("drift.format"))
    ] = OutputFormat.TEXT,
    confidence: Annotated[
        float, typer.Option("--confidence", help=text("compare.confidence"))
    ] = DEFAULT_CONFIDENCE,
    project: Annotated[
        Path | None, typer.Option("--project", help=text("option.project"), show_default=False)
    ] = None,
    no_color: Annotated[bool, typer.Option("--no-color", help=text("option.no_color"))] = False,
) -> None:
    errors = make_console(no_color=no_color, stderr=True)
    root, result = open_project(project, ResolveMode.LENIENT, errors)
    directory = store_root(root)
    if not directory.is_dir():
        raise fail(errors, text("compare.no_runs", path=display_path(directory)))
    project_name = None if result.project is None else result.project.manifest.project
    if earlier is None and later is None and project_name is None:
        raise fail(errors, text("drift.no_project"))
    try:
        store = open_local_store(root)
        report = detect_drift(
            store,
            project=project_name,
            earlier=None if earlier is None else resolve_run_ref(store, earlier),
            later=None if later is None else resolve_run_ref(store, later),
            options=CompareOptions(confidence=confidence),
        )
    except ValidationError:
        raise fail(errors, text("compare.bad_confidence")) from None
    except (
        CompareError,
        RunNotFoundError,
        TagNotFoundError,
        InvalidObjectKeyError,
        CorruptRecordError,
    ) as error:
        raise fail(errors, str(error)) from None
    except OSError as error:
        path = error.filename or directory
        raise fail(errors, text("error.unreadable", path=path, reason=error.strerror)) from None

    if output_format is OutputFormat.JSON:
        sys.stdout.write(report.model_dump_json(indent=2) + "\n")
    else:
        _print(report, make_console(no_color=no_color))
    raise typer.Exit(EXIT_OK)


def _print(report: DriftReport, console: Console) -> None:
    console.print(text("drift.run", role="earlier", run_id=report.earlier_run_id))
    console.print(text("drift.run", role="later", run_id=report.later_run_id))
    console.print(text("drift.heading", state="yes" if report.drifted else "no"))
    for change in report.changes:
        console.print(
            text(
                "drift.change",
                metric=_name(change),
                direction=change.direction,
                delta=f"{change.delta:.4g}",
            )
        )


def _name(change: DriftChange) -> str:
    if not change.labels:
        return change.metric
    labels = ",".join(f"{key}={value}" for key, value in sorted(change.labels.items()))
    return f"{change.metric}{{{labels}}}"
