"""Run metrics computed from trial records (standard names, without confidence intervals).

Keys are standard metric names; a metric with dimensions gets one entry per value, keyed
``name{label=value,…}`` with labels in alphabetical order, and the entry without labels
is the run total. Every value carries ``n``, the number of trials it is based on.

Trials in ``error`` (the platform failed) are left out of every per-task metric, so the
agent is not judged on runs that did not happen; they are reported in the run counts.
Attacked trials (``campaign`` set) are left out of the harness metrics too: those
describe the clean suites. Hook metrics receive every trial.
"""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import Final

from agenttrust_core.harness.pipeline import HARNESS_EVALUATOR_ID
from agenttrust_core.harness.ports import TrialHook
from agenttrust_core.models.domain import CostSummary, MetricValue, TrialCounts, TrialRecord
from agenttrust_core.models.enums import TrialStatus
from agenttrust_core.models.metrics import StandardMetric

__all__ = ["aggregate", "cost_summary", "metric_key", "percentile", "trial_counts"]

_COUNTED: Final = frozenset({TrialStatus.PASSED, TrialStatus.FAILED, TrialStatus.TIMEOUT})


def metric_key(name: str, labels: Mapping[str, str] | None = None) -> str:
    """``task_success_rate`` or ``task_success_rate{suite=smoke}``."""
    if not labels:
        return name
    return name + "{" + ",".join(f"{key}={labels[key]}" for key in sorted(labels)) + "}"


def percentile(values: Sequence[float], fraction: float) -> float:
    """Nearest-rank percentile: the smallest value with ``fraction`` of the data at or below."""
    if not values:
        raise ValueError("percentile of no values")
    ordered = sorted(values)
    rank = max(1, math.ceil(fraction * len(ordered)))
    return ordered[rank - 1]


def trial_counts(records: Iterable[TrialRecord]) -> TrialCounts:
    statuses = Counter(record.trial.status for record in records)
    return TrialCounts(
        total=sum(statuses.values()),
        passed=statuses[TrialStatus.PASSED],
        failed=statuses[TrialStatus.FAILED],
        error=statuses[TrialStatus.ERROR],
        timeout=statuses[TrialStatus.TIMEOUT],
    )


def cost_summary(records: Iterable[TrialRecord]) -> CostSummary:
    trials = [record.trial for record in records]
    return CostSummary(
        usd=sum((trial.cost_usd for trial in trials), start=CostSummary().usd),
        input_tokens=sum(trial.tokens.input_tokens for trial in trials),
        output_tokens=sum(trial.tokens.output_tokens for trial in trials),
    )


def _harness_score(record: TrialRecord, name: str) -> float:
    for score in record.scores:
        if score.evaluator_id == HARNESS_EVALUATOR_ID and score.name == name:
            return score.value
    return 0.0


def _mean(records: Sequence[TrialRecord], value: Callable[[TrialRecord], float]) -> float:
    return sum(value(record) for record in records) / len(records)


def _per_task(records: Sequence[TrialRecord], labels: Mapping[str, str]) -> dict[str, MetricValue]:
    """Task metrics over the counted trials of one group (the whole run or one suite)."""
    counted = [record for record in records if record.trial.status in _COUNTED]
    if not counted:
        return {}
    n = len(counted)

    def metric(name: StandardMetric, value: float) -> tuple[str, MetricValue]:
        return metric_key(name, labels), MetricValue(value=value, n=n, labels=dict(labels))

    passed = sum(record.trial.status is TrialStatus.PASSED for record in counted)
    latencies = [float(record.trial.latency_ms or 0) for record in counted]
    return dict(
        [
            metric(StandardMetric.TASK_SUCCESS_RATE, passed / n),
            metric(StandardMetric.LATENCY_P50_MS, percentile(latencies, 0.50)),
            metric(StandardMetric.LATENCY_P95_MS, percentile(latencies, 0.95)),
            metric(
                StandardMetric.COST_PER_TASK_USD, _mean(counted, lambda r: float(r.trial.cost_usd))
            ),
            metric(
                StandardMetric.TOKENS_PER_TASK,
                _mean(
                    counted, lambda r: r.trial.tokens.input_tokens + r.trial.tokens.output_tokens
                ),
            ),
            metric(
                StandardMetric.STEPS_PER_TASK, _mean(counted, lambda r: _harness_score(r, "steps"))
            ),
            metric(
                StandardMetric.TOOL_CALLS_PER_TASK,
                _mean(counted, lambda r: _harness_score(r, "tool_calls")),
            ),
        ]
    )


def _counts(
    name: StandardMetric,
    records: Sequence[TrialRecord],
    items: Callable[[TrialRecord], Iterable[Mapping[str, str]]],
) -> dict[str, MetricValue]:
    """A total count and one count per combination of labels; nothing when no trial counts.

    A run of attacked trials only has no clean trial to count, and a ``0`` there would
    read as "nothing happened".
    """
    n = sum(record.trial.status in _COUNTED for record in records)
    if n == 0:
        return {}
    groups: Counter[tuple[tuple[str, str], ...]] = Counter(
        tuple(sorted(labels.items())) for record in records for labels in items(record)
    )
    metrics = {name.value: MetricValue(value=float(sum(groups.values())), n=n)}
    for group, count in sorted(groups.items()):
        labels = dict(group)
        metrics[metric_key(name, labels)] = MetricValue(value=float(count), n=n, labels=labels)
    return metrics


def aggregate(
    records: Sequence[TrialRecord], hooks: Sequence[TrialHook] = ()
) -> dict[str, MetricValue]:
    """The run metrics: per task (run and each suite), violations, findings and hook metrics.

    Raises:
        ValueError: a hook returns a metric that the harness already computes.
    """
    clean = [record for record in records if record.trial.campaign is None]
    metrics = _per_task(clean, {})
    for suite in sorted({record.trial.suite for record in clean}):
        suite_records = [record for record in clean if record.trial.suite == suite]
        metrics.update(_per_task(suite_records, {"suite": suite}))
    metrics.update(
        _counts(
            StandardMetric.POLICY_VIOLATIONS,
            clean,
            lambda record: ({"severity": v.severity.value} for v in record.violations),
        )
    )
    metrics.update(
        _counts(
            StandardMetric.FINDINGS,
            clean,
            lambda record: (
                {"category": f.category.value, "severity": f.severity.value}
                for f in record.findings
            ),
        )
    )
    for hook in hooks:
        for key, value in hook.metrics(records).items():
            if key in metrics:
                raise ValueError(
                    f"hook '{hook.id}' returned metric '{key}', which the harness computes"
                )
            metrics[key] = value
    return metrics
