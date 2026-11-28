"""Interval for one absolute rate, mean, or percentile.

The cases of the run are resampled with replacement and every trial of a drawn case
stays with it. The interval is the expanded percentile of those draws, the same
interval a comparison uses. Fewer than two cases has no interval.
"""

from __future__ import annotations

import hashlib

from agenttrust_core.gates.rules import TOO_FEW_CASES
from agenttrust_core.gates.values import Observed
from agenttrust_core.harness.metrics import percentile
from agenttrust_core.models.config.gate import GateCondition, ThresholdCondition
from agenttrust_core.models.metrics import COUNT_METRICS, METRIC_CLASS, StandardMetric
from agenttrust_core.stats import (
    CaseMean,
    CasePercentile,
    case_bootstrap,
    case_data,
    suggested_cases,
)

_PERCENTILE = {
    StandardMetric.LATENCY_P50_MS.value: 0.50,
    StandardMetric.LATENCY_P95_MS.value: 0.95,
}


def interval_seed(run_id: str, gate_version: str, condition_id: str) -> int:
    """A seed fixed by the run, the gate version, and the condition."""
    digest = hashlib.sha256(f"{run_id}\n{gate_version}\n{condition_id}".encode()).digest()
    return int.from_bytes(digest[:8], "big")


def uses_interval(condition: GateCondition) -> bool:
    """Whether an ordering condition on a rate, mean, or percentile uses an interval."""
    if not isinstance(condition, ThresholdCondition) or condition.op in ("==", "!="):
        return False
    if condition.metric in COUNT_METRICS:
        return False
    kind = METRIC_CLASS.get(condition.metric)
    return kind in ("rate", "percentile") or condition.metric.startswith("x-")


def condition_interval(
    observed: Observed,
    condition: GateCondition,
    *,
    confidence: float,
    resamples: int,
    seed: int,
) -> tuple[tuple[float, float] | None, str | None]:
    """``(low, high)`` for the condition, or a note when the interval cannot be built."""
    if not uses_interval(condition) or not observed.rows:
        return None, None
    if len(observed.rows) < 2:
        return None, TOO_FEW_CASES
    data = case_data(observed.rows)
    fraction = _PERCENTILE.get(condition.metric)
    statistic = CaseMean() if fraction is None else CasePercentile(fraction)
    interval = case_bootstrap(
        data,
        statistic,
        confidence=confidence,
        resamples=resamples,
        seed=seed,
    )
    return (interval.low, interval.high), None


def suggested_note(
    observed: Observed, condition: GateCondition, *, confidence: float
) -> str | None:
    """How many cases would keep the interval off the threshold, when that can be estimated."""
    if not isinstance(condition, ThresholdCondition) or len(observed.rows) < 2:
        return None
    fraction = _PERCENTILE.get(condition.metric)
    if fraction is None:
        summaries = [sum(row) / len(row) for row in observed.rows]
    else:
        summaries = [percentile(row, fraction) for row in observed.rows]
    hint = suggested_cases(summaries, observed.value - condition.value, alpha=1.0 - confidence)
    if hint is None:
        return None
    return f"suggested cases {hint}"
