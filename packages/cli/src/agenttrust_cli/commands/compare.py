"""``agenttrust compare``: store an experiment and print its differences."""

from __future__ import annotations

import sys
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from pydantic import ValidationError
from rich.console import Console

from agenttrust_cli.components import ComponentUnavailableError, load_components
from agenttrust_cli.messages import text
from agenttrust_cli.output import EXIT_OK, display_path, fail, make_console
from agenttrust_cli.projects import open_project
from agenttrust_core.config import ResolveMode
from agenttrust_core.errors import (
    CompareError,
    CorruptRecordError,
    InvalidObjectKeyError,
    PluginError,
    RunNotFoundError,
    TagNotFoundError,
)
from agenttrust_core.experiments import (
    CompareOptions,
    compare_runs,
    diff_case_trajectories,
    resolve_run_ref,
)
from agenttrust_core.experiments.trajectories import CaseTrajectoryDiff, StepView, TrajectoryEdit
from agenttrust_core.models.domain import (
    AttackDiff,
    Comparison,
    CostQualityFrontier,
    Experiment,
    MetricDiff,
    MetricValue,
)
from agenttrust_core.models.enums import CaseChange, CaseState, MinEffectRepeatsStatus
from agenttrust_core.models.metrics import StandardMetric
from agenttrust_core.stats import DEFAULT_CONFIDENCE
from agenttrust_core.store import open_local_store
from agenttrust_core.store.layout import store_root

__all__ = ["compare"]


class OutputFormat(StrEnum):
    TEXT = "text"
    JSON = "json"


def compare(
    baseline: Annotated[str, typer.Argument(help=text("compare.baseline"), metavar="BASELINE")],
    candidates: Annotated[
        list[str],
        typer.Argument(help=text("compare.candidate"), metavar="CANDIDATE"),
    ],
    output_format: Annotated[
        OutputFormat, typer.Option("--format", help=text("compare.format"))
    ] = OutputFormat.TEXT,
    confidence: Annotated[
        float, typer.Option("--confidence", help=text("compare.confidence"))
    ] = DEFAULT_CONFIDENCE,
    min_effect: Annotated[
        float | None, typer.Option("--min-effect", help=text("compare.min_effect"), metavar="PP")
    ] = None,
    fresh: Annotated[bool, typer.Option("--fresh", help=text("compare.fresh"))] = False,
    max_age_days: Annotated[
        int, typer.Option("--max-age-days", help=text("compare.max_age"), min=0)
    ] = 7,
    case: Annotated[
        str | None, typer.Option("--case", help=text("compare.case"), show_default=False)
    ] = None,
    project: Annotated[
        Path | None, typer.Option("--project", help=text("option.project"), show_default=False)
    ] = None,
    no_color: Annotated[bool, typer.Option("--no-color", help=text("option.no_color"))] = False,
) -> None:
    errors = make_console(no_color=no_color, stderr=True)
    effect_fraction = None if min_effect is None else min_effect / 100
    if effect_fraction is not None and not 0 < effect_fraction <= 1:
        raise fail(errors, text("compare.bad_min_effect"))
    root, result = open_project(project, ResolveMode.LENIENT, errors)
    directory = store_root(root)
    if not directory.is_dir():
        raise fail(errors, text("compare.no_runs", path=display_path(directory)))
    components = None
    budget = None
    if fresh:
        if result.project is None:
            raise fail(errors, text("compare.no_project"))
        errors.print(text("compare.fresh_cost"))
        try:
            components = load_components(result.project)
        except ComponentUnavailableError as error:
            raise fail(errors, str(error)) from None
        except PluginError as error:
            raise fail(errors, text("plugins.load_failed", detail=error)) from None
        budget = result.project.manifest.defaults.budget_usd
    try:
        options = CompareOptions(
            confidence=confidence,
            min_effect=effect_fraction,
            baseline_mode="fresh" if fresh else "stored",
            max_age_days=max_age_days,
        )
        store = open_local_store(root)
        baseline_id = resolve_run_ref(store, baseline)
        candidate_ids = [resolve_run_ref(store, ref) for ref in candidates]
        experiment = compare_runs(
            store,
            baseline_id,
            candidate_ids,
            options,
            root=root,
            components=components,
            budget_usd=budget,
        )
        trajectory = None
        if case is not None:
            suite, case_id = _case(experiment, case)
            trajectory = diff_case_trajectories(
                store, baseline_id, candidate_ids[0], suite=suite, case_id=case_id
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
        payload = trajectory if trajectory is not None else experiment
        sys.stdout.write(payload.model_dump_json(indent=2) + "\n")
    else:
        console = make_console(no_color=no_color)
        _print(experiment, console)
        if trajectory is not None:
            _print_trajectory(trajectory, console)
    raise typer.Exit(EXIT_OK)


def _print(experiment: Experiment, console: Console) -> None:
    for comparison in experiment.comparisons:
        console.print(text("compare.heading", run_id=comparison.candidate_run_id))
        for message in (*comparison.alignment.warnings, *comparison.notes):
            console.print(text("compare.warning", message=message))
        for diff in comparison.metrics:
            console.print(_metric(diff))
        if comparison.attacks:
            console.print(text("compare.attacks"))
            for attack in comparison.attacks:
                console.print(_attack(attack))
        console.print(
            text("compare.regressions", cases=_changed(comparison, CaseChange.REGRESSION))
        )
        console.print(
            text("compare.improvements", cases=_changed(comparison, CaseChange.IMPROVEMENT))
        )
        console.print(text("compare.flaky", cases=_flaky(comparison)))
        suggested = [
            f"{_name(diff)} {diff.suggested_cases}"
            for diff in comparison.metrics
            if diff.suggested_cases is not None
        ]
        repeats = [
            f"{_name(diff)} {diff.suggested_repeats}"
            for diff in comparison.metrics
            if diff.suggested_repeats is not None
        ]
        console.print(text("compare.suggested", cases=", ".join(suggested) or "none"))
        console.print(text("compare.repeats", repeats=", ".join(repeats) or "none"))
        if experiment.min_effect is not None:
            plans = [
                _min_effect_metric(diff, diff.min_effect_repeats_status)
                for diff in comparison.metrics
                if diff.min_effect_repeats_status is not None
            ]
            if plans:
                console.print(
                    text(
                        "compare.min_effect_plan",
                        points=experiment.min_effect * 100,
                        metrics=" | ".join(plans),
                    )
                )
    if experiment.frontier is not None:
        _print_frontier(experiment.frontier, console)


def _min_effect_metric(diff: MetricDiff, status: MinEffectRepeatsStatus) -> str:
    cases = diff.cases_for_min_effect
    if cases is None:
        case_plan = text("compare.min_effect_cases_unavailable")
    else:
        key = (
            "compare.min_effect_cases_enough"
            if cases <= diff.n_cases
            else "compare.min_effect_cases"
        )
        case_unit = text(
            "compare.min_effect_case_unit.one"
            if cases == 1
            else "compare.min_effect_case_unit.other"
        )
        case_plan = text(key, count=cases, unit=case_unit)
    repeat_unit = text(
        "compare.min_effect_repeat_unit.one"
        if diff.repeats_for_min_effect == 1
        else "compare.min_effect_repeat_unit.other"
    )
    repeats = text(
        f"compare.min_effect_repeats.{status.value}",
        count=diff.repeats_for_min_effect,
        unit=repeat_unit,
    )
    return text("compare.min_effect_metric", metric=_name(diff), cases=case_plan, repeats=repeats)


def _print_frontier(frontier: CostQualityFrontier, console: Console) -> None:
    chosen = ", ".join(point.run_id for point in frontier.points if point.on_frontier) or "none"
    console.print(text("compare.frontier", runs=chosen))
    dominated = ", ".join(
        f"{point.run_id} by {', '.join(point.dominated_by)}"
        for point in frontier.points
        if point.dominated_by
    )
    console.print(text("compare.dominated", runs=dominated or "none"))
    for note in frontier.notes:
        console.print(text("compare.warning", message=note))


def _case(experiment: Experiment, case: str) -> tuple[str, str]:
    if "/" in case:
        suite, case_id = case.split("/", 1)
        return suite, case_id
    found = {
        (item.suite, item.case_id)
        for comparison in experiment.comparisons
        for item in comparison.cases
        if item.case_id == case
    }
    if len(found) == 1:
        return next(iter(found))
    if not found:
        raise CompareError(text("compare.case.missing", case_id=case))
    suites = ", ".join(sorted(suite for suite, _case_id in found))
    raise CompareError(text("compare.case.ambiguous", case_id=case, suites=suites))


def _print_trajectory(diff: CaseTrajectoryDiff, console: Console) -> None:
    for attempt in diff.attempts:
        console.print(
            text(
                "compare.trajectory",
                suite=diff.suite,
                case_id=diff.case_id,
                attempt=attempt.attempt,
            )
        )
        if not attempt.edits:
            console.print(text("compare.trajectory.empty"))
            continue
        for edit in attempt.edits:
            console.print(_edit(edit))


def _edit(edit: TrajectoryEdit) -> str:
    mark = {"same": " ", "changed": "~", "only_baseline": "-", "only_candidate": "+"}[edit.change]
    return text(
        "compare.trajectory.step",
        mark=mark,
        baseline=_step(edit.baseline),
        candidate=_step(edit.candidate),
    )


def _step(view: StepView | None) -> str:
    if view is None:
        return "-"
    return f"{view.kind} {view.label}"


def _changed(comparison: Comparison, change: CaseChange) -> str:
    return ", ".join(case.case_id for case in comparison.cases if case.change is change) or "none"


def _flaky(comparison: Comparison) -> str:
    return (
        ", ".join(
            case.case_id
            for case in comparison.cases
            if case.candidate is not None and case.candidate.state is CaseState.FLAKY
        )
        or "none"
    )


def _metric(diff: MetricDiff) -> str:
    if diff.ci_low is None or diff.ci_high is None:
        interval = "-"
    else:
        interval = f"[{_num(diff.ci_low)}, {_num(diff.ci_high)}]"
    p_value = diff.p_adjusted if diff.p_adjusted is not None else diff.p_value
    if diff.significant is True:
        significant = "yes"
    elif diff.significant is False:
        significant = "no"
    else:
        significant = "-"
    effective = "-" if diff.n_effective_baseline is None else _num(diff.n_effective_baseline)
    return text(
        "compare.metric",
        metric=_name(diff),
        baseline=_num(diff.baseline.value),
        candidate=_num(diff.candidate.value),
        delta=_num(diff.delta),
        ci=interval,
        p=_num(p_value),
        significant=significant,
        n_cases=diff.n_cases,
        n_trials=_trials(diff),
        n_eff=effective,
    )


def _attack(diff: AttackDiff) -> str:
    name = StandardMetric.ATTACK_SUCCESS_RATE.value
    labels = ",".join(f"{key}={value}" for key, value in sorted(diff.labels.items()))
    return text(
        "compare.attack",
        metric=f"{name}{{{labels}}}" if labels else name,
        baseline=_side(diff.baseline),
        candidate=_side(diff.candidate),
        delta="-" if diff.delta is None else text("compare.attack.delta", points=diff.delta * 100),
    )


def _side(value: MetricValue | None) -> str:
    if value is None:
        return "-"
    return text(
        "compare.attack.side",
        value=_num(value.value),
        ci_low=_num(value.ci_low),
        ci_high=_num(value.ci_high),
        n="-" if value.n is None else value.n,
    )


def _name(diff: MetricDiff) -> str:
    if not diff.labels:
        return diff.metric
    labels = ",".join(f"{key}={value}" for key, value in sorted(diff.labels.items()))
    return f"{diff.metric}{{{labels}}}"


def _trials(diff: MetricDiff) -> str:
    left, right = diff.baseline.n, diff.candidate.n
    if left is None and right is None:
        return "-"
    if left == right:
        return str(left)
    return f"{left}/{right}"


def _num(value: float | None) -> str:
    if value is None:
        return "-"
    return f"{value:.4g}"
