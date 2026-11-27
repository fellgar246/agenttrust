"""Which compared runs are worth keeping when success and cost both matter."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal

from agenttrust_core.models.domain import Comparison, CostQualityFrontier, FrontierPoint
from agenttrust_core.models.metrics import StandardMetric

__all__ = ["cost_quality_frontier"]

_QUALITY = StandardMetric.TASK_SUCCESS_RATE.value
_COST = StandardMetric.COST_PER_TASK_USD.value
_Side = Literal["baseline", "candidate"]


@dataclass(frozen=True, slots=True)
class _Reading:
    run_id: str
    success: float | None
    cost: float | None


def cost_quality_frontier(
    baseline_run_id: str, comparisons: Sequence[Comparison]
) -> CostQualityFrontier:
    """Place the baseline and each candidate on success against cost.

    A run dominates another when its success is at least as high, its cost is at
    least as low, and one of the two is strictly better. A run missing either
    number is listed and left off the frontier.

    Raises:
        ValueError: ``comparisons`` is empty.
    """
    if not comparisons:
        raise ValueError("a frontier needs the baseline and at least one candidate")
    rows = [_reading(baseline_run_id, comparisons[0], "baseline")]
    rows.extend(_reading(item.candidate_run_id, item, "candidate") for item in comparisons)
    dominated = {row.run_id: _dominated_by(row, rows) for row in rows}
    points = tuple(
        FrontierPoint(
            run_id=row.run_id,
            success_rate=row.success,
            cost_usd=row.cost,
            on_frontier=_placed(row) and not dominated[row.run_id],
            dominated_by=tuple(dominated[row.run_id]),
        )
        for row in rows
    )
    return CostQualityFrontier(points=points, notes=tuple(_notes(rows)))


def _reading(run_id: str, comparison: Comparison, side: _Side) -> _Reading:
    return _Reading(run_id, _value(comparison, _QUALITY, side), _value(comparison, _COST, side))


def _value(comparison: Comparison, name: str, side: _Side) -> float | None:
    for diff in comparison.metrics:
        if diff.metric == name and not diff.labels:
            metric = diff.baseline if side == "baseline" else diff.candidate
            return float(metric.value)
    return None


def _placed(row: _Reading) -> bool:
    return row.success is not None and row.cost is not None


def _dominated_by(row: _Reading, rows: Sequence[_Reading]) -> tuple[str, ...]:
    if row.success is None or row.cost is None:
        return ()
    success, cost = row.success, row.cost
    return tuple(
        other.run_id
        for other in rows
        if other.run_id != row.run_id and _dominates(other, success, cost)
    )


def _dominates(winner: _Reading, success: float, cost: float) -> bool:
    """Whether ``winner`` dominates a placed run with this success and cost."""
    if winner.success is None or winner.cost is None:
        return False
    as_good = winner.success >= success and winner.cost <= cost
    strictly_better = winner.success > success or winner.cost < cost
    return as_good and strictly_better


def _notes(rows: Sequence[_Reading]) -> tuple[str, ...]:
    notes: list[str] = []
    for row in rows:
        if row.success is None:
            notes.append(f"run {row.run_id} has no {_QUALITY}")
        if row.cost is None:
            notes.append(f"run {row.run_id} has no {_COST}")
    return tuple(notes)
