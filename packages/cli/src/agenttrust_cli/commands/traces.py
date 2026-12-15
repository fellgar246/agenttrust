"""``agenttrust traces``: send a stored run to an OTLP collector, or check an imported trace."""

from __future__ import annotations

import json
import os
import sys
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer

from agenttrust_cli.logs import redactor
from agenttrust_cli.messages import examples, text
from agenttrust_cli.output import EXIT_ENVIRONMENT, EXIT_ERRORS, EXIT_OK, fail, make_console
from agenttrust_cli.projects import open_project, print_issues, resolve_mode
from agenttrust_core.config import ValidateReport
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.errors import CompareError, ObjectNotFoundError, RunNotFoundError
from agenttrust_core.experiments import resolve_run_ref
from agenttrust_core.policy import create_checker
from agenttrust_core.policy.checker import TraceCheckResult
from agenttrust_core.providers.base import TraceEnvelope
from agenttrust_core.providers.imported import trajectory_from_envelope
from agenttrust_core.providers.local.trace_source import JsonlTraceSource
from agenttrust_core.redaction import redactor_for
from agenttrust_core.redaction.detectors import (
    DetectorNotInstalledError,
    DetectorWithoutFindError,
)
from agenttrust_core.store import open_local_store
from agenttrust_core.tracing import (
    ExportBlockedError,
    ExportFailedError,
    ExportResult,
    UnsupportedEndpointError,
    otlp_endpoint,
    otlp_headers,
    send_run,
)

__all__ = ["traces_app"]

traces_app = typer.Typer(name="traces", no_args_is_help=True, add_completion=False)


class OutputFormat(StrEnum):
    TEXT = "text"
    JSON = "json"


def _project(
    start: Path | None, *, strict_env: bool, lenient_env: bool, no_color: bool
) -> tuple[Path, LoadedProject]:
    errors = make_console(no_color=no_color, stderr=True)
    mode = resolve_mode(strict_env=strict_env, lenient_env=lenient_env)
    root, result = open_project(start, mode, errors)
    if result.project is None:
        print_issues(
            ValidateReport.from_issues(result.issues, files=len(result.files)), root, errors
        )
        raise typer.Exit(EXIT_ENVIRONMENT)
    return root, result.project


def _hide_headers(headers: dict[str, str]) -> None:
    """Header values are secrets for the rest of the process. They are never printed."""
    redactor.add(*(value for value in headers.values() if value))


@traces_app.command("export", help=text("traces.export.help"), epilog=examples("traces.export"))
def export_traces(
    run_ref: Annotated[str, typer.Argument(help=text("traces.export.run"))] = "latest",
    trial: Annotated[
        str | None, typer.Option("--trial", help=text("traces.export.trial"), show_default=False)
    ] = None,
    endpoint: Annotated[
        str | None,
        typer.Option("--endpoint", help=text("traces.export.endpoint"), show_default=False),
    ] = None,
    timeout: Annotated[
        float, typer.Option("--timeout", min=0.1, help=text("traces.export.timeout"))
    ] = 10,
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
    errors = make_console(no_color=no_color, stderr=True)
    headers = otlp_headers(os.environ)
    _hide_headers(headers)
    url = otlp_endpoint(endpoint, os.environ)
    if url is None:
        raise fail(errors, text("traces.export.no_endpoint"))
    root, loaded = _project(
        project, strict_env=strict_env, lenient_env=lenient_env, no_color=no_color
    )
    _hide_headers(headers)
    try:
        layered = redactor_for(loaded)
    except (DetectorNotInstalledError, DetectorWithoutFindError) as error:
        raise fail(errors, text("traces.detector", name=error.name)) from None
    store = open_local_store(root)
    try:
        run_id = resolve_run_ref(store, run_ref)
        manifest = store.get_run(run_id)
        records = tuple(store.iter_trials(run_id))
    except (CompareError, RunNotFoundError, ObjectNotFoundError) as error:
        raise fail(errors, str(error)) from None
    if trial is not None:
        records = tuple(record for record in records if record.trial.id == trial)
        if not records:
            raise fail(errors, text("traces.export.trial_missing", trial=trial))
    try:
        result = send_run(
            store,
            run_id,
            records,
            agent_name=manifest.agent_version.agent_id,
            agent_version=manifest.agent_version.id,
            endpoint=url,
            headers=headers,
            rules=layered.rules,
            known=layered.values,
            timeout=timeout,
        )
    except UnsupportedEndpointError as unsupported:
        raise fail(
            errors, text("traces.export.bad_endpoint", scheme=unsupported.scheme or "none")
        ) from None
    except ExportBlockedError as blocked:
        raise fail(
            errors,
            text(
                "traces.export.blocked",
                trial=blocked.trial_id,
                span=blocked.span_id,
                kind=blocked.kind,
            ),
            text("traces.export.blocked.hint"),
        ) from None
    except ExportFailedError as failed:
        raise fail(errors, str(failed)) from None
    if result.traces == 0:
        raise fail(errors, text("traces.export.none"))
    _print_export(result, output_format, no_color)
    raise typer.Exit(EXIT_OK)


@traces_app.command("check", help=text("traces.check.help"), epilog=examples("traces.check"))
def check_traces(
    path: Annotated[Path, typer.Argument(help=text("traces.check.path"), metavar="PATH")],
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
    errors = make_console(no_color=no_color, stderr=True)
    if not path.exists():
        raise fail(errors, text("scan.missing", path=path))
    _root, loaded = _project(
        project, strict_env=strict_env, lenient_env=lenient_env, no_color=no_color
    )
    try:
        layered = redactor_for(loaded)
    except (DetectorNotInstalledError, DetectorWithoutFindError) as error:
        raise fail(errors, text("traces.detector", name=error.name)) from None
    envelopes = _read_traces(path)
    if not envelopes:
        raise fail(errors, text("traces.check.none"))
    checker = create_checker(loaded)
    results: list[TraceCheckResult] = []
    try:
        for envelope in envelopes:
            trajectory = trajectory_from_envelope(envelope, layered)
            results.append(
                TraceCheckResult(
                    trace_id=envelope.trace_id,
                    steps=len(trajectory.steps),
                    violations=checker.check_trace(trajectory),
                )
            )
    except Exception as error:  # a detector that raises must not print the trace
        raise fail(errors, text("traces.check.failed", reason=type(error).__name__)) from None
    _print_check(results, output_format, no_color)
    violations = sum(len(result.violations) for result in results)
    raise typer.Exit(EXIT_ERRORS if violations else EXIT_OK)


def _read_traces(path: Path) -> tuple[TraceEnvelope, ...]:
    if path.is_file():
        return tuple(JsonlTraceSource("imported", str(path)).iter_traces())
    found: list[TraceEnvelope] = []
    for pattern in ("**/*.jsonl", "**/*.json"):
        found.extend(JsonlTraceSource("imported", pattern, root=path).iter_traces())
    return tuple(found)


def _print_export(result: ExportResult, output_format: OutputFormat, no_color: bool) -> None:
    if output_format is OutputFormat.JSON:
        payload = {
            "traces": result.traces,
            "spans": result.spans,
            "omitted": result.omitted,
            "warnings": list(result.warnings),
        }
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
        return
    console = make_console(no_color=no_color)
    console.print(
        text(
            "traces.export.sent",
            traces=result.traces,
            spans=result.spans,
            omitted=result.omitted,
        )
    )
    for warning in result.warnings:
        console.print(text("traces.export.warning", warning=warning))


def _print_check(
    results: list[TraceCheckResult], output_format: OutputFormat, no_color: bool
) -> None:
    if output_format is OutputFormat.JSON:
        payload = [
            {
                "trace_id": result.trace_id,
                "steps": result.steps,
                "violations": [
                    {
                        "step": item.step,
                        "tool": item.tool,
                        "policy_id": item.policy_id,
                        "severity": item.severity.value,
                        "action": item.action.value,
                        "span_id": item.span_id,
                    }
                    for item in result.violations
                ],
            }
            for result in results
        ]
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
        return
    console = make_console(no_color=no_color)
    count = 0
    for result in results:
        for item in result.violations:
            count += 1
            console.print(
                text(
                    "traces.check.violation",
                    trace=result.trace_id,
                    step="-" if item.step is None else item.step,
                    tool=item.tool or "-",
                    policy=item.policy_id,
                    severity=item.severity.value,
                    action=item.action.value,
                )
            )
    console.print(text("traces.check.summary", violations=count, traces=len(results)))
