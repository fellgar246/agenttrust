"""Whether the latest scheduled run moved away from the one before it."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Literal

from pydantic import Field, FiniteFloat

from agenttrust_core.errors import CompareError
from agenttrust_core.models.base import ATModel
from agenttrust_core.models.domain import Experiment
from agenttrust_core.models.enums import RunStatus, RunTrigger
from agenttrust_core.models.ids import ExperimentId, RunId
from agenttrust_core.store.base import ResultStore, RunFilter

__all__ = ["DriftChange", "DriftReport", "drift_from", "resolve_scheduled_pair"]

_SCHEDULED_SCAN = 100
"""Newest scheduled runs considered when choosing the latest pair."""


class DriftChange(ATModel):
    """One metric whose change between the two runs is significant."""

    metric: str
    labels: Mapping[str, str] = Field(default_factory=dict)
    delta: FiniteFloat
    """Later minus earlier."""
    direction: Literal["up", "down"]


class DriftReport(ATModel):
    """The stored comparison of two successive runs, and the metrics that moved."""

    earlier_run_id: RunId
    later_run_id: RunId
    experiment_id: ExperimentId
    drifted: bool
    """True when at least one metric changed significantly."""
    changes: tuple[DriftChange, ...] = ()


def resolve_scheduled_pair(store: ResultStore, project: str) -> tuple[str, str]:
    """The two most recently started completed runs with trigger ``schedule``.

    Returns ``(earlier, later)`` by ``started_at``. A tie falls back to the run id.

    Raises:
        CompareError: the project has fewer than two such runs.
    """
    summaries = store.list_runs(
        RunFilter(
            status=frozenset({RunStatus.COMPLETED}),
            trigger=frozenset({RunTrigger.SCHEDULE}),
        ),
        limit=_SCHEDULED_SCAN,
    )
    rows = [item for item in summaries if item.project == project and item.started_at is not None]
    rows.sort(key=lambda item: (item.started_at, item.run_id))
    if len(rows) < 2:
        raise CompareError("need two completed scheduled runs")
    earlier, later = rows[-2], rows[-1]
    return earlier.run_id, later.run_id


def drift_from(experiment: Experiment) -> DriftReport:
    """Metrics of a one-candidate experiment whose adjusted test is significant.

    A change of zero is not drift. The report names metrics and deltas only.

    Raises:
        CompareError: the experiment compares more than one candidate.
    """
    if len(experiment.comparisons) != 1:
        raise CompareError("drift compares one later run with the one before it")
    comparison = experiment.comparisons[0]
    changes = tuple(
        DriftChange(
            metric=diff.metric,
            labels=dict(diff.labels),
            delta=diff.delta,
            direction="up" if diff.delta > 0 else "down",
        )
        for diff in comparison.metrics
        if diff.significant is True and diff.delta != 0
    )
    return DriftReport(
        earlier_run_id=experiment.baseline_run_id,
        later_run_id=comparison.candidate_run_id,
        experiment_id=experiment.id,
        drifted=bool(changes),
        changes=changes,
    )
