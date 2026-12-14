"""Render a static comparison from stored summaries and an optional step-only diff."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Final, Literal

from jinja2 import Environment, PackageLoader, StrictUndefined

from agenttrust_core.experiments.trajectories import CaseTrajectoryDiff
from agenttrust_core.models.domain import (
    CaseDiff,
    Comparison,
    CostQualityFrontier,
    Experiment,
    MetricDiff,
    MetricValue,
    Run,
)
from agenttrust_core.models.enums import CaseChange, CaseState
from agenttrust_core.models.metrics import METRIC_DIRECTION, PROPORTION_METRICS, StandardMetric
from agenttrust_core.reporting.formatting import format_percent, format_usd
from agenttrust_core.reporting.html import CSP, agent_text

__all__ = ["render_compare_html"]

_ENVIRONMENT: Final = Environment(
    loader=PackageLoader("agenttrust_core.reporting", "templates"),
    autoescape=True,
    undefined=StrictUndefined,
    trim_blocks=True,
    lstrip_blocks=True,
    keep_trailing_newline=True,
)

_CASE_GROUPS: Final = ("Regressions", "Improvements", "Flaky", "Unchanged", "Unmatched")
_DeltaStyle = Literal["good", "bad", "ns"]


@dataclass(frozen=True, slots=True)
class _MetricCell:
    value: str
    interval: str | None
    n: int | None


@dataclass(frozen=True, slots=True)
class _MetricRow:
    metric: MetricDiff
    baseline: _MetricCell
    candidate: _MetricCell
    delta: str
    interval: str | None
    verdict: str
    style: _DeltaStyle


@dataclass(frozen=True, slots=True)
class _Candidate:
    number: int
    comparison: Comparison
    metrics: tuple[_MetricRow, ...]
    headline: _MetricRow | None
    case_groups: dict[str, list[CaseDiff]]


@dataclass(frozen=True, slots=True)
class _FrontierMark:
    x: float
    y: float
    label: str
    on_frontier: bool


def _value(metric: str, value: float) -> str:
    if metric in PROPORTION_METRICS:
        return format_percent(value)
    if metric == StandardMetric.COST_PER_TASK_USD:
        return format_usd(value)
    if metric in (StandardMetric.LATENCY_P50_MS, StandardMetric.LATENCY_P95_MS):
        return f"{value:.4g} ms"
    return f"{value:.4g}"


def _delta(metric: str, value: float) -> str:
    if metric in PROPORTION_METRICS:
        return f"{value * 100:+.1f} pp"
    if metric == StandardMetric.COST_PER_TASK_USD:
        return f"{'+' if value >= 0 else '-'}{format_usd(abs(value))}"
    if metric in (StandardMetric.LATENCY_P50_MS, StandardMetric.LATENCY_P95_MS):
        return f"{value:+.4g} ms"
    return f"{value:+.4g}"


def _cell(metric: str, value: MetricValue) -> _MetricCell:
    interval = None
    if value.ci_low is not None and value.ci_high is not None:
        interval = f"{_value(metric, value.ci_low)} to {_value(metric, value.ci_high)}"
    return _MetricCell(_value(metric, value.value), interval, value.n)


def _verdict(diff: MetricDiff) -> tuple[str, _DeltaStyle]:
    if diff.significant is None:
        return "No adjusted verdict", "ns"
    if not diff.significant:
        return "Not significant", "ns"
    direction = METRIC_DIRECTION.get(diff.metric)
    if direction is None or diff.delta == 0:
        return "Significant change", "ns"
    if (diff.delta > 0) == (direction == "higher"):
        return "Improvement", "good"
    return "Regression", "bad"


def _metric_row(diff: MetricDiff) -> _MetricRow:
    interval = None
    if diff.ci_low is not None and diff.ci_high is not None:
        interval = f"{_delta(diff.metric, diff.ci_low)} to {_delta(diff.metric, diff.ci_high)}"
    verdict, style = _verdict(diff)
    return _MetricRow(
        diff,
        _cell(diff.metric, diff.baseline),
        _cell(diff.metric, diff.candidate),
        _delta(diff.metric, diff.delta),
        interval,
        verdict,
        style,
    )


def _case_group(case: CaseDiff) -> str:
    match case.change:
        case CaseChange.REGRESSION | CaseChange.DEGRADED:
            return "Regressions"
        case CaseChange.IMPROVEMENT | CaseChange.STABILIZED:
            return "Improvements"
        case CaseChange.UNMATCHED:
            return "Unmatched"
        case _:
            if getattr(case.candidate, "state", None) is CaseState.FLAKY:
                return "Flaky"
            return "Unchanged"


def _candidate(number: int, comparison: Comparison) -> _Candidate:
    groups: dict[str, list[CaseDiff]] = {group: [] for group in _CASE_GROUPS}
    for case in comparison.cases:
        groups[_case_group(case)].append(case)
    rows = tuple(_metric_row(diff) for diff in comparison.metrics)
    headline = next(
        (row for row in rows if row.metric.metric == StandardMetric.TASK_SUCCESS_RATE), None
    )
    return _Candidate(number, comparison, rows, headline, groups)


def _utc(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")


def _position(value: float) -> str:
    """Scale a proportion to the x-coordinate of the inline interval plot."""
    return f"{min(1.0, max(0.0, value)) * 100:.4f}"


def _frontier_plot(
    frontier: CostQualityFrontier | None,
) -> tuple[float, tuple[_FrontierMark, ...]] | None:
    if frontier is None:
        return None
    points = [
        (number, point.cost_usd, point.success_rate, point.on_frontier)
        for number, point in enumerate(frontier.points)
        if point.cost_usd is not None and point.success_rate is not None
    ]
    if len(points) < 2:
        return None
    max_cost = max(0.0001, max(cost for _, cost, _, _ in points))
    marks = tuple(
        _FrontierMark(
            x=56 + 352 * (cost / max_cost),
            y=150 - 120 * success,
            label=f"{'Baseline' if number == 0 else f'Candidate {number}'} · "
            f"{format_percent(success)} · {format_usd(cost)} per task",
            on_frontier=on_frontier,
        )
        for number, cost, success, on_frontier in points
    )
    return max_cost, marks


_ENVIRONMENT.filters.update(
    agent_text=agent_text,
    attack_cell=lambda value: _cell(StandardMetric.ATTACK_SUCCESS_RATE, value),
    percent=format_percent,
    position=_position,
    usd=format_usd,
    utc=_utc,
)


def render_compare_html(
    experiment: Experiment,
    runs: Sequence[Run],
    *,
    tags: Sequence[tuple[str, str]] = (),
    trajectory: CaseTrajectoryDiff | None = None,
    now: datetime | None = None,
) -> bytes:
    """Render the experiment's runs in comparison order without reading trial payloads."""
    candidates = tuple(
        _candidate(number, comparison)
        for number, comparison in enumerate(experiment.comparisons, 1)
    )
    run_by_id = {run.id: run for run in runs}
    ordered = tuple(run_by_id[run_id] for run_id in experiment.run_ids)
    tags_by_id: dict[str, list[str]] = defaultdict(list)
    for name, run_id in sorted(tags):
        tags_by_id[run_id].append(name)
    return (
        _ENVIRONMENT.get_template("compare.html.j2")
        .render(
            experiment=experiment,
            runs=ordered,
            tags=tags_by_id,
            candidates=candidates,
            has_security=any(item.comparison.attacks for item in candidates),
            trajectory=trajectory,
            frontier_plot=_frontier_plot(experiment.frontier),
            baseline_age=max(0, (experiment.created_at - ordered[0].started_at).days),
            generated=_utc(now or datetime.now(UTC)),
            csp=CSP,
        )
        .encode("utf-8")
    )
