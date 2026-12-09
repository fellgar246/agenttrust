"""``agenttrust report``: show or export the report of a stored run."""

from __future__ import annotations

import io
import sys
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Final

import typer
from rich.console import Console

from agenttrust_cli.messages import text
from agenttrust_cli.output import EXIT_OK, display_path, fail, make_console
from agenttrust_cli.projects import open_project
from agenttrust_cli.publish import publish_check, refuse_secrets
from agenttrust_cli.summary import render_summary
from agenttrust_core.config import ResolveMode
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.errors import CorruptRecordError, InvalidObjectKeyError, RunNotFoundError
from agenttrust_core.models.domain import RunManifest, RunReport
from agenttrust_core.reporting import (
    REPORT_FILES,
    ReportFormat,
    build_report,
    load_trajectories,
    render_html,
    render_json,
    render_junit,
)
from agenttrust_core.store import ResultStore, open_local_store
from agenttrust_core.store.layout import artifact_key, store_root

__all__ = ["LATEST", "OutputFormat", "report"]

LATEST: Final = "latest"


class OutputFormat(StrEnum):
    TEXT = "text"
    JSON = "json"
    JUNIT = "junit"
    HTML = "html"


def _no_runs(errors: Console, directory: Path) -> typer.Exit:
    path = display_path(directory)
    return fail(errors, text("report.no_runs", path=path), text("report.no_runs.hint"))


def _same_configuration(project: LoadedProject | None, manifest: RunManifest) -> bool:
    """Whether the project still has the suites the run used, unchanged."""
    if project is None or project.hashes is None:
        return False
    current = project.hashes.suites
    return all(current.get(suite.name) == suite.config_hash for suite in manifest.suites)


def _text(report: RunReport, root: Path, no_color: bool, *, to_file: bool) -> bytes | None:
    """The terminal summary; printed (``None``) or, for a file, returned without styles.

    A file names the HTML report relative to the project, never by an absolute path:
    the file may be published, and a local path says whose machine it came from.
    """
    key = artifact_key(report.run.id, REPORT_FILES[ReportFormat.HTML][0])
    html = store_root(root) / key
    if not to_file:
        path = display_path(html) if html.is_file() else None
        render_summary(report, make_console(no_color=no_color), report_path=path)
        return None
    relative = _relative(html, root) if html.is_file() else None
    buffer = io.StringIO()
    plain = Console(file=buffer, color_system=None, soft_wrap=True)
    render_summary(report, plain, report_path=relative)
    return buffer.getvalue().encode("utf-8")


def _relative(path: Path, root: Path) -> str | None:
    """``path`` relative to the project root, or ``None`` when it lies outside it."""
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return None


def _render(store: ResultStore, report: RunReport, output_format: OutputFormat) -> bytes:
    if output_format is OutputFormat.JSON:
        return render_json(report)
    if output_format is OutputFormat.JUNIT:
        return render_junit(report)
    return render_html(report, load_trajectories(store, report))


def report(
    run_id: Annotated[str, typer.Argument(metavar="RUN_ID", help=text("report.run"))] = LATEST,
    output_format: Annotated[
        OutputFormat, typer.Option("--format", help=text("report.format"))
    ] = OutputFormat.TEXT,
    output: Annotated[
        Path | None, typer.Option("--output", help=text("report.output"), show_default=False)
    ] = None,
    project: Annotated[
        Path | None, typer.Option("--project", help=text("option.project"), show_default=False)
    ] = None,
    no_color: Annotated[bool, typer.Option("--no-color", help=text("option.no_color"))] = False,
) -> None:
    errors = make_console(no_color=no_color, stderr=True)
    root, result = open_project(project, ResolveMode.LENIENT, errors)
    directory = store_root(root)
    if not directory.is_dir():
        raise _no_runs(errors, directory)

    try:
        store = open_local_store(root)
        if run_id == LATEST:
            latest = store.list_runs(limit=1)
            if not latest:
                raise _no_runs(errors, directory)
            run_id = latest[0].run_id
        manifest = store.get_run(run_id)
        same = _same_configuration(result.project, manifest)
        built = build_report(store, run_id, project=result.project if same else None)
        if output_format is OutputFormat.TEXT:
            data = _text(built, root, no_color, to_file=output is not None)
        else:
            data = _render(store, built, output_format)
    except (RunNotFoundError, InvalidObjectKeyError):
        raise fail(
            errors,
            text("report.not_found", run_id=run_id, path=display_path(directory)),
            text("report.not_found.hint"),
        ) from None
    except CorruptRecordError as error:
        raise fail(errors, text("report.corrupt", run_id=run_id, reason=error)) from None
    except OSError as error:
        path = error.filename or directory
        raise fail(errors, text("error.unreadable", path=path, reason=error.strerror)) from None

    if data is not None:
        if output is None:
            sys.stdout.buffer.write(data)
            sys.stdout.flush()
        else:
            refuse_secrets(publish_check(result.project, errors), data, output, errors)
            try:
                output.write_bytes(data)
            except OSError as error:
                raise fail(
                    errors, text("error.unwritable", path=output, reason=error.strerror)
                ) from None
            make_console(no_color=no_color).print(text("report.written", path=display_path(output)))
    raise typer.Exit(EXIT_OK)
