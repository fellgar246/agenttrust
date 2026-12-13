"""``agenttrust gate``: decide a stored run, and record an override without editing it.

The command does not execute the candidate. A gate with ``baseline_mode: fresh``
re-runs that baseline first, then decides. The Markdown summary and the JUnit file
are rendered and scanned for possible secrets before the decision is stored, so a
file that would leak one stops the command and nothing is saved. The decision is
stored before anything is printed or written: a decision that was not saved is not
reported.
"""

from __future__ import annotations

import difflib
import json
import sys
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from pydantic import ValidationError
from rich.console import Console

from agenttrust_cli.components import ComponentUnavailableError, load_components
from agenttrust_cli.messages import text
from agenttrust_cli.output import EXIT_ERRORS, EXIT_OK, fail, make_console
from agenttrust_cli.projects import open_project
from agenttrust_cli.publish import publish_check, refuse_secrets
from agenttrust_core.config import ResolveMode
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.errors import (
    CompareError,
    CorruptRecordError,
    GateCheckError,
    GateDecisionAlreadyExistsError,
    GateDecisionNotFoundError,
    GateNotFoundError,
    GateOverrideAlreadyExistsError,
    HarnessError,
    InvalidObjectKeyError,
    PluginError,
    RunNotFoundError,
    TagNotFoundError,
)
from agenttrust_core.experiments import resolve_run_ref
from agenttrust_core.experiments.baseline import fresh_baseline
from agenttrust_core.gates import (
    GateOptions,
    candidate_run,
    chain_names,
    check_gate,
    render_gate_junit,
    render_summary,
    render_text,
)
from agenttrust_core.harness.extension import RerunReport, extend_inconclusive
from agenttrust_core.harness.pipeline import HarnessComponents
from agenttrust_core.models.config import BaselineCondition
from agenttrust_core.models.domain import GateDecision, GateOverride
from agenttrust_core.models.enums import GateResult
from agenttrust_core.models.ids import is_valid_id, new_id
from agenttrust_core.store import open_local_store
from agenttrust_core.store.base import CORRUPT, ResultStore
from agenttrust_core.store.layout import store_root

__all__ = ["gate_app", "gate_check", "gate_override", "gate_status"]


class OutputFormat(StrEnum):
    TEXT = "text"
    JSON = "json"


class StatusFormat(StrEnum):
    TEXT = "text"
    JSON = "json"
    BADGE = "badge"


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
    no_rerun: Annotated[bool, typer.Option("--no-rerun", help=text("gate.check.no_rerun"))] = False,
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
        candidate_run(store, result.project, run_id)  # before a fresh baseline spends anything
        names = chain_names(result.project, gate)
        report = _extend(errors, store, result.project, names, run_id, rerun=not no_rerun)
        decided: dict[str, GateDecision] = {}
        for name in names:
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
            options = GateOptions(
                baseline=baseline if name == gate else None,
                skip_rerun=no_rerun,
                rerun=report,
            )
            decided[name] = check_gate(
                store,
                result.project,
                name,
                run_id,
                options,
                baseline_run_id=fresh_id,
                required=tuple(decided[item] for item in model.requires),
            )
        decision = decided[gate]  # the chain ends with the gate that was asked for
        outputs = _outputs(decision, junit=junit, summary=summary, report_url=report_url)
        check = publish_check(result.project, errors)
        for path, content in outputs:
            refuse_secrets(check, content, path, errors)
        for checked in decided.values():
            store.write_gate_decision(checked)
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
        for path, content in outputs:
            path.write_text(content, encoding="utf-8")
    except OSError as error:
        path = error.filename or directory
        raise fail(errors, text("error.unwritable", path=path, reason=error.strerror)) from None
    if output_format is OutputFormat.JSON:
        sys.stdout.write(decision.model_dump_json(indent=2) + "\n")
    else:
        make_console(no_color=no_color).print(render_text(decision), end="")
    raise typer.Exit(EXIT_ERRORS if decision.blocked else EXIT_OK)


@gate_app.command("override", help=text("gate.override.help"))
def gate_override(
    decision: Annotated[
        str, typer.Argument(help=text("gate.override.decision"), metavar="DECISION")
    ],
    justification: Annotated[
        str, typer.Option("--justification", help=text("gate.override.justification"))
    ],
    approver: Annotated[str, typer.Option("--approver", help=text("gate.override.approver"))],
    expires: Annotated[str, typer.Option("--expires", help=text("gate.override.expires"))],
    output_format: Annotated[
        OutputFormat, typer.Option("--format", help=text("gate.override.format"))
    ] = OutputFormat.TEXT,
    project: Annotated[
        Path | None, typer.Option("--project", help=text("option.project"), show_default=False)
    ] = None,
    no_color: Annotated[bool, typer.Option("--no-color", help=text("option.no_color"))] = False,
) -> None:
    """Record who approved an exception, why, and when it expires. The decision stays."""
    errors = make_console(no_color=no_color, stderr=True)
    root, result = open_project(project, ResolveMode.LENIENT, errors)
    if result.project is None:
        raise fail(errors, text("gate.no_project"))
    if not is_valid_id(decision, "gdc"):
        raise fail(errors, text("gate.override.bad_decision", decision=decision[:60]))
    try:
        expires_at = _parse_expires(expires)
    except ValueError:
        raise fail(errors, text("gate.override.bad_expires")) from None
    created_at = datetime.now(UTC)
    if expires_at <= created_at:
        raise fail(errors, text("gate.override.past"))
    try:
        override = GateOverride(
            id=new_id("ovr"),
            decision_id=decision,
            justification=justification,
            approver=approver,
            expires_at=expires_at,
            created_at=created_at,
        )
    except ValidationError:
        raise fail(errors, text("gate.override.bad_text")) from None
    directory = store_root(root)
    try:
        store = open_local_store(root)
        store.write_gate_override(override)
    except (
        GateDecisionNotFoundError,
        GateOverrideAlreadyExistsError,
        InvalidObjectKeyError,
    ) as error:
        raise fail(errors, str(error)) from None
    except OSError as error:
        path = error.filename or directory
        raise fail(errors, text("error.unwritable", path=path, reason=error.strerror)) from None
    if output_format is OutputFormat.JSON:
        sys.stdout.write(override.model_dump_json(indent=2) + "\n")
    else:
        make_console(no_color=no_color).print(
            text(
                "gate.override.line",
                id=override.id,
                decision_id=override.decision_id,
                approver=override.approver,
                expires=override.expires_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
            )
        )
    raise typer.Exit(EXIT_OK)


@gate_app.command("status", help=text("gate.status.help"))
def gate_status(
    gate: Annotated[str, typer.Argument(help=text("gate.status.gate"), metavar="GATE")],
    output_format: Annotated[
        StatusFormat, typer.Option("--format", help=text("gate.status.format"))
    ] = StatusFormat.TEXT,
    project: Annotated[
        Path | None, typer.Option("--project", help=text("option.project"), show_default=False)
    ] = None,
    no_color: Annotated[bool, typer.Option("--no-color", help=text("option.no_color"))] = False,
) -> None:
    """Print the latest stored decision for a gate. Does not decide again."""
    errors = make_console(no_color=no_color, stderr=True)
    root, result = open_project(project, ResolveMode.LENIENT, errors)
    if result.project is None:
        raise fail(errors, text("gate.no_project"))
    directory = store_root(root)
    try:
        if gate not in result.project.gates:
            raise GateNotFoundError(gate, known=tuple(result.project.gates))
        store = open_local_store(root)
        found = store.list_gate_decisions(limit=1, gate_id=gate)
    except (GateCheckError, CorruptRecordError, InvalidObjectKeyError) as error:
        raise fail(errors, str(error)) from None
    except OSError as error:
        path = error.filename or directory
        raise fail(errors, text("error.unreadable", path=path, reason=error.strerror)) from None
    if not found:
        raise fail(errors, text("gate.status.none", gate=gate))
    decision = found[0]
    if output_format is StatusFormat.JSON:
        sys.stdout.write(_status_json(decision))
    elif output_format is StatusFormat.BADGE:
        sys.stdout.write(_badge(decision))
    else:
        blocked = "yes" if decision.blocked else "no"
        make_console(no_color=no_color).print(
            text(
                "gate.status.line",
                gate=decision.gate_id,
                result=decision.result.value,
                blocked=blocked,
                id=decision.id,
            )
        )
    raise typer.Exit(EXIT_ERRORS if decision.blocked else EXIT_OK)


def _status_json(decision: GateDecision) -> str:
    payload = {
        "blocked": decision.blocked,
        "created_at": decision.created_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "decision_id": decision.id,
        "gate": decision.gate_id,
        "result": decision.result.value,
    }
    return json.dumps(payload) + "\n"


def _badge(decision: GateDecision) -> str:
    if decision.blocked and decision.result is GateResult.FAIL:
        color = "red"
    elif decision.blocked:
        color = "orange"
    elif decision.result is GateResult.PASS:
        color = "green"
    else:
        color = "yellow"
    payload = {
        "schemaVersion": 1,
        "label": decision.gate_id,
        "message": decision.result.value.lower(),
        "color": color,
    }
    return json.dumps(payload) + "\n"


def _parse_expires(value: str) -> datetime:
    """``YYYY-MM-DD`` ends that UTC day. A timestamp without a zone is UTC."""
    raw = value.strip()
    try:
        if len(raw) == 10:
            day = datetime.fromisoformat(raw).replace(tzinfo=UTC)
            return day + timedelta(days=1) - timedelta(seconds=1)
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        raise ValueError(raw) from None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _extend(
    errors: Console,
    store: ResultStore,
    project: LoadedProject,
    names: tuple[str, ...],
    run_id: str,
    *,
    rerun: bool,
) -> RerunReport | None:
    """Add trials when a gate in the chain asks for a rerun. ``None`` when none does."""
    if not rerun:
        return None
    if not any(project.gates[name].model.on_inconclusive.action == "rerun" for name in names):
        return None

    def load() -> HarnessComponents:
        try:
            return load_components(project)
        except ComponentUnavailableError as error:
            raise fail(errors, str(error)) from None
        except PluginError as error:
            raise fail(errors, text("plugins.load_failed", detail=error)) from None

    def warn(trials: int, usd: Decimal) -> None:
        errors.print(text("gate.rerun_cost", trials=trials, usd=usd))

    return extend_inconclusive(
        store,
        project,
        names,
        run_id,
        budget_usd=project.manifest.defaults.budget_usd,
        on_cost=warn,
        load=load,
    )


def _fresh_baseline(
    errors: Console,
    store: ResultStore,
    root: Path,
    project: LoadedProject,
    gate_name: str,
    run_id: str,
    baseline: str | None,
) -> str | None:
    gate = project.gates[gate_name].model  # chain_names checked the name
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
    except PluginError as error:
        raise fail(errors, text("plugins.load_failed", detail=error)) from None
    source = resolve_run_ref(store, ref)
    return fresh_baseline(
        store,
        root,
        source,
        run_id,
        components,
        budget_usd=project.manifest.defaults.budget_usd,
    )


def _outputs(
    decision: GateDecision,
    *,
    junit: Path | None,
    summary: Path | None,
    report_url: str | None,
) -> list[tuple[Path, str]]:
    """The files to write, rendered: JUnit first, then the Markdown summary."""
    rendered: list[tuple[Path, str]] = []
    if junit is not None:
        rendered.append((junit, render_gate_junit(decision)))
    if summary is not None:
        rendered.append((summary, render_summary(decision, report_url=report_url)))
    return rendered


def _missing_run(store: ResultStore, error: RunNotFoundError) -> str:
    known = [summary.run_id for summary in store.list_runs(limit=20) if summary.status != CORRUPT]
    quoted = str(error).split("'")
    needle = quoted[1] if len(quoted) >= 3 else ""
    matches = difflib.get_close_matches(needle, known, n=1, cutoff=0.6)
    hint = f"; did you mean '{matches[0]}'?" if matches else ""
    available = ", ".join(known) or "none"
    return f"{error}{hint}; runs: {available}"
