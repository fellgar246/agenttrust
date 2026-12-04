"""Interval for one absolute condition.

A proportion of trials (``task_success_rate``, ``attack_success_rate`` and the other
rates whose trials are 0 or 1) uses the Wilson interval at the effective sample size
of its cases, the same interval the run stores. Any other rate, mean, or percentile
resamples the cases of the run and takes the expanded percentile of those draws. A
per-case metric (``pass_at_k``, ``pass_pow_k``, ``flaky_rate``) uses the Wilson
interval over its cases. Fewer than two cases has no interval.
"""

from __future__ import annotations

import hashlib

from agenttrust_core.gates.rules import TOO_FEW_CASES
from agenttrust_core.gates.values import Observed
from agenttrust_core.harness.metrics import percentile
from agenttrust_core.models.config.gate import GateCondition, ThresholdCondition
from agenttrust_core.models.metrics import (
    METRIC_CLASS,
    PROPORTION_METRICS,
    StandardMetric,
    metric_uses_interval,
)
from agenttrust_core.stats import (
    CaseMean,
    CasePercentile,
    binary_rows,
    case_bootstrap,
    case_data,
    clustered_proportion_interval,
    proportion_cases,
    suggested_cases,
    wilson_interval,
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
    """Whether an ordering condition is decided from an interval.

    ``==`` and ``!=`` are not, including on a per-case metric. Counts are not.
    """
    if not isinstance(condition, ThresholdCondition) or condition.op in ("==", "!="):
        return False
    return metric_uses_interval(condition.metric)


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
    if METRIC_CLASS.get(condition.metric) == "per_case":
        return _wilson(observed, confidence)
    if len(observed.rows) < 2:
        return None, TOO_FEW_CASES
    if condition.metric in PROPORTION_METRICS and binary_rows(observed.rows):
        proportion = clustered_proportion_interval(observed.rows, confidence=confidence)
        return (proportion.low, proportion.high), None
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


def _wilson(observed: Observed, confidence: float) -> tuple[tuple[float, float] | None, str | None]:
    """Wilson interval over the 0/1 case rows. Deterministic: it does not use a seed."""
    cases = len(observed.rows)
    if cases < 2:
        return None, TOO_FEW_CASES
    successes = round(sum(row[0] for row in observed.rows))
    low, high = wilson_interval(successes, cases, confidence)
    return (low, high), None


def suggested_note(
    observed: Observed, condition: GateCondition, *, confidence: float
) -> str | None:
    """How many cases would keep the interval off the threshold, when that can be estimated."""
    if not isinstance(condition, ThresholdCondition) or len(observed.rows) < 2:
        return None
    if METRIC_CLASS.get(condition.metric) == "per_case":
        hint = proportion_cases(observed.value, condition.value, condition.op, confidence)
        if hint is None:
            return None
        return f"suggested cases {hint}"
    fraction = _PERCENTILE.get(condition.metric)
    if fraction is None:
        summaries = [sum(row) / len(row) for row in observed.rows]
    else:
        summaries = [percentile(row, fraction) for row in observed.rows]
    hint = suggested_cases(summaries, observed.value - condition.value, alpha=1.0 - confidence)
    if hint is None:
        return None
    return f"suggested cases {hint}"
