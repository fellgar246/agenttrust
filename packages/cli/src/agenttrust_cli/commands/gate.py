"""``agenttrust gate check``: decide a stored run and write the CI outputs.

The command does not execute the candidate. A gate with ``baseline_mode: fresh``
re-runs that baseline first, then decides. The decision is stored before anything
is printed or written: a decision that was not saved is not reported.
"""

from __future__ import annotations

import difflib
import sys
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from agenttrust_cli.components import ComponentUnavailableError, load_components
from agenttrust_cli.messages import text
from agenttrust_cli.output import EXIT_ERRORS, EXIT_OK, fail, make_console
from agenttrust_cli.projects import open_project
from agenttrust_core.config import ResolveMode
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.errors import (
    CompareError,
    CorruptRecordError,
    GateCheckError,
    GateDecisionAlreadyExistsError,
    HarnessError,
    InvalidObjectKeyError,
    RunNotFoundError,
    TagNotFoundError,
)
from agenttrust_core.experiments import resolve_run_ref
from agenttrust_core.experiments.baseline import fresh_baseline
from agenttrust_core.gates import (
    GateOptions,
    chain_names,
    check_gate,
    render_gate_junit,
    render_summary,
    render_text,
)
from agenttrust_core.models.config import BaselineCondition
from agenttrust_core.models.domain import GateDecision
from agenttrust_core.store import open_local_store
from agenttrust_core.store.base import CORRUPT, ResultStore
from agenttrust_core.store.layout import store_root

__all__ = ["gate_app", "gate_check"]


class OutputFormat(StrEnum):
    TEXT = "text"
    JSON = "json"


gate_app = typer.Typer(
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_show_locals=False,
)


@gate_app.command("check", help=text("gate.check.help"))
def gate_check(
    gate: Annotated[str, typer.Argument(help=text("gate.check.gate"), metavar="GATE")],
    run: Annotated[str, typer.Option("--run", help=text("gate.check.run"))] = "latest",
    baseline: Annotated[
        str | None,
        typer.Option("--baseline", help=text("gate.check.baseline"), show_default=False),
    ] = None,
    output_format: Annotated[
        OutputFormat, typer.Option("--format", help=text("gate.check.format"))
    ] = OutputFormat.TEXT,
    junit: Annotated[
        Path | None, typer.Option("--junit", help=text("gate.check.junit"), show_default=False)
    ] = None,
    summary: Annotated[
        Path | None,
        typer.Option("--summary", help=text("gate.check.summary"), show_default=False),
    ] = None,
    report_url: Annotated[
        str | None,
        typer.Option("--report-url", help=text("gate.check.report_url"), show_default=False),
    ] = None,
    project: Annotated[
        Path | None, typer.Option("--project", help=text("option.project"), show_default=False)
    ] = None,
    no_color: Annotated[bool, typer.Option("--no-color", help=text("option.no_color"))] = False,
) -> None:
    errors = make_console(no_color=no_color, stderr=True)
    root, result = open_project(project, ResolveMode.LENIENT, errors)
    if result.project is None:
        raise fail(errors, text("gate.no_project"))
    directory = store_root(root)
    try:
        store = open_local_store(root)
    except OSError as error:
        path = error.filename or directory
        raise fail(errors, text("error.unreadable", path=path, reason=error.strerror)) from None
    try:
        run_id = resolve_run_ref(store, run)
        decided: dict[str, GateDecision] = {}
        decision: GateDecision | None = None
        for name in chain_names(result.project, gate):
            model = result.project.gates[name].model
            fresh_id = _fresh_baseline(
                errors,
                store,
                root,
                result.project,
                name,
                run_id,
                baseline if name == gate else None,
            )
            options = GateOptions(baseline=baseline) if name == gate else GateOptions()
            decision = check_gate(
                store,
                result.project,
                name,
                run_id,
                options,
                baseline_run_id=fresh_id,
                required=tuple(decided[item] for item in model.requires),
            )
            store.write_gate_decision(decision)
            decided[name] = decision
        if decision is None:
            raise GateCheckError(f"gate '{gate}' was not found")
    except RunNotFoundError as error:
        raise fail(errors, _missing_run(store, error)) from None
    except (
        GateCheckError,
        CompareError,
        TagNotFoundError,
        InvalidObjectKeyError,
        CorruptRecordError,
        HarnessError,
        GateDecisionAlreadyExistsError,
    ) as error:
        raise fail(errors, str(error)) from None
    except OSError as error:
        path = error.filename or directory
        raise fail(errors, text("error.unwritable", path=path, reason=error.strerror)) from None
    try:
        _write_outputs(decision, junit=junit, summary=summary, report_url=report_url)
    except OSError as error:
        path = error.filename or directory
        raise fail(errors, text("error.unwritable", path=path, reason=error.strerror)) from None
    if output_format is OutputFormat.JSON:
        sys.stdout.write(decision.model_dump_json(indent=2) + "\n")
    else:
        make_console(no_color=no_color).print(render_text(decision), end="")
    raise typer.Exit(EXIT_ERRORS if decision.blocked else EXIT_OK)


def _fresh_baseline(
    errors: Console,
    store: ResultStore,
    root: Path,
    project: LoadedProject,
    gate_name: str,
    run_id: str,
    baseline: str | None,
) -> str | None:
    loaded = project.gates.get(gate_name)
    if loaded is None or loaded.model.gate != gate_name:
        return None
    gate = loaded.model
    if gate.baseline_mode != "fresh":
        return None
    if not any(isinstance(condition, BaselineCondition) for condition in gate.conditions):
        return None
    ref = baseline or gate.baseline
    if ref is None:
        raise GateCheckError("the gate sets no baseline")
    errors.print(text("gate.fresh_cost"))
    try:
        components = load_components(project)
    except ComponentUnavailableError as error:
        raise fail(errors, str(error)) from None
    source = resolve_run_ref(store, ref)
    return fresh_baseline(
        store,
        root,
        source,
        run_id,
        components,
        budget_usd=project.manifest.defaults.budget_usd,
    )


def _write_outputs(
    decision: GateDecision,
    *,
    junit: Path | None,
    summary: Path | None,
    report_url: str | None,
) -> None:
    if junit is not None:
        junit.write_text(render_gate_junit(decision), encoding="utf-8")
    if summary is not None:
        summary.write_text(
            render_summary(decision, report_url=report_url),
            encoding="utf-8",
        )


def _missing_run(store: ResultStore, error: RunNotFoundError) -> str:
    known = [summary.run_id for summary in store.list_runs(limit=20) if summary.status != CORRUPT]
    quoted = str(error).split("'")
    needle = quoted[1] if len(quoted) >= 3 else ""
    matches = difflib.get_close_matches(needle, known, n=1, cutoff=0.6)
    hint = f"; did you mean '{matches[0]}'?" if matches else ""
    available = ", ".join(known) or "none"
    return f"{error}{hint}; runs: {available}"
