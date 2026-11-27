"""The cost-quality frontier keeps tradeoffs and drops dominated runs."""

from __future__ import annotations

from pathlib import Path

import pytest
from experiment_runs import TrialSpec, make_run, persist

from agenttrust_core.experiments import compare_runs, cost_quality_frontier
from agenttrust_core.models.domain import Alignment, Comparison, MetricDiff, MetricValue
from agenttrust_core.models.enums import TrialStatus
from agenttrust_core.models.ids import new_id


def test_a_dominated_run_drops_off_and_a_missing_cost_stays_off() -> None:
    baseline = new_id("run")
    cheap = new_id("run")
    strong = new_id("run")
    worse = new_id("run")
    unpriced = new_id("run")
    frontier = cost_quality_frontier(
        baseline,
        (
            _comparison(cheap, success=0.5, cost=0.01),
            _comparison(strong, success=0.9, cost=0.05),
            _comparison(worse, success=0.7, cost=0.04),
            _comparison(unpriced, success=0.9, cost=None),
        ),
    )
    by_id = {point.run_id: point for point in frontier.points}
    assert by_id[baseline].on_frontier is True
    assert by_id[cheap].on_frontier is True
    assert by_id[strong].on_frontier is True
    assert by_id[worse].on_frontier is False
    assert by_id[worse].dominated_by == (baseline,)
    assert by_id[unpriced].on_frontier is False
    assert by_id[unpriced].dominated_by == ()
    assert any(unpriced in note and "cost_per_task_usd" in note for note in frontier.notes)


def test_a_stored_comparison_keeps_the_same_frontier(tmp_path: Path) -> None:
    baseline = make_run(
        _trials((TrialStatus.PASSED, TrialStatus.PASSED, TrialStatus.FAILED), "0.03")
    )
    cheap = make_run(_trials((TrialStatus.PASSED, TrialStatus.FAILED, TrialStatus.FAILED), "0.01"))
    strong = make_run(_trials((TrialStatus.PASSED, TrialStatus.PASSED, TrialStatus.PASSED), "0.05"))
    worse = make_run(_trials((TrialStatus.PASSED, TrialStatus.PASSED, TrialStatus.FAILED), "0.04"))
    store = persist(tmp_path, baseline, cheap, strong, worse)
    experiment = compare_runs(
        store,
        baseline[0].run.id,
        [cheap[0].run.id, strong[0].run.id, worse[0].run.id],
    )
    assert experiment.frontier is not None
    assert experiment.frontier == cost_quality_frontier(
        experiment.baseline_run_id, experiment.comparisons
    )
    on_frontier = {point.run_id for point in experiment.frontier.points if point.on_frontier}
    assert on_frontier == {baseline[0].run.id, cheap[0].run.id, strong[0].run.id}
    dominated = next(
        point for point in experiment.frontier.points if point.run_id == worse[0].run.id
    )
    assert dominated.dominated_by == (baseline[0].run.id,)


def _trials(statuses: tuple[TrialStatus, ...], cost: str) -> tuple[TrialSpec, ...]:
    return tuple(
        TrialSpec(f"c{index}", status=status, cost_usd=cost)
        for index, status in enumerate(statuses)
    )


def _comparison(run_id: str, *, success: float, cost: float | None) -> Comparison:
    base_success = 0.8
    base_cost = 0.03
    metrics = [
        MetricDiff(
            metric="task_success_rate",
            baseline=MetricValue(value=base_success, n=3),
            candidate=MetricValue(value=success, n=3),
            delta=success - base_success,
            n_cases=3,
        )
    ]
    if cost is not None:
        metrics.append(
            MetricDiff(
                metric="cost_per_task_usd",
                baseline=MetricValue(value=base_cost, n=3),
                candidate=MetricValue(value=cost, n=3),
                delta=cost - base_cost,
                n_cases=3,
            )
        )
    return Comparison(
        candidate_run_id=run_id,
        seed=1,
        alignment=Alignment(paired_cases=(), baseline_only=(), candidate_only=()),
        metrics=tuple(metrics),
    )


def test_a_frontier_needs_a_comparison_and_names_a_missing_success_rate() -> None:
    with pytest.raises(ValueError, match="at least one candidate"):
        cost_quality_frontier(new_id("run"), ())
    baseline, unscored = new_id("run"), new_id("run")
    priced = _comparison(unscored, success=0.5, cost=0.02)
    only_cost = priced.model_copy(
        update={"metrics": tuple(m for m in priced.metrics if m.metric != "task_success_rate")}
    )
    frontier = cost_quality_frontier(baseline, (only_cost,))
    assert [point.on_frontier for point in frontier.points] == [False, False]
    assert f"run {unscored} has no task_success_rate" in frontier.notes
