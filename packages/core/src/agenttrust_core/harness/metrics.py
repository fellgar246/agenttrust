"""Run metrics computed from trial records.

Keys are standard metric names; a metric with dimensions gets one entry per value, keyed
``name{label=value,…}`` with labels in alphabetical order, and the entry without labels
is the run total. Every value carries ``n``, the number of trials (or cases) it is based on.

With a run ``seed``, each task metric of the run, of each suite and of each tag also
carries an interval over its cases. ``task_success_rate`` is a proportion of trials
and carries the Wilson interval at the effective sample size of its cases; the other
task metrics carry a case-bootstrap interval. The seed of a metric is derived from the
run seed and the metric key, so the same run always yields the same interval, and
fewer than two cases leaves it empty. ``pass_at_k``, ``pass_pow_k`` and ``flaky_rate`` are
proportions of cases and carry a Wilson interval; they do not need the seed. A case
with several tags is counted in full under each of them.

Trials in ``error`` (the platform failed) are left out of every per-task metric, so the
agent is not judged on runs that did not happen; they are reported in the run counts.
They still count as not passed for ``pass_at_k`` and ``pass_pow_k``. Attacked trials
(``campaign`` set) are left out of the harness metrics too: those describe the clean
suites. Hook metrics receive every trial.
"""

from __future__ import annotations

import hashlib
import math
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from agenttrust_core.harness.pipeline import HARNESS_EVALUATOR_ID
from agenttrust_core.harness.ports import TrialHook
from agenttrust_core.models.domain import CostSummary, MetricValue, TrialCounts, TrialRecord
from agenttrust_core.models.enums import TrialStatus
from agenttrust_core.models.metrics import StandardMetric
from agenttrust_core.stats import (
    DEFAULT_CONFIDENCE,
    DEFAULT_RESAMPLES,
    CaseMean,
    CasePercentile,
    case_bootstrap,
    case_data,
    clustered_proportion_interval,
    wilson_interval,
)

__all__ = [
    "CaseOutcome",
    "add_cost",
    "aggregate",
    "case_outcomes",
    "cost_summary",
    "metric_key",
    "metric_seed",
    "percentile",
    "trial_counts",
]

_COUNTED: Final = frozenset({TrialStatus.PASSED, TrialStatus.FAILED, TrialStatus.TIMEOUT})
_CaseKey = tuple[str, str]
# Task metrics whose interval resamples cases. A fraction marks a nearest-rank percentile;
# the others are trial-weighted means. Counts stay without an interval.
_INTERVALS: Final = (
    (StandardMetric.TASK_SUCCESS_RATE, None),
    (StandardMetric.LATENCY_P50_MS, 0.50),
    (StandardMetric.LATENCY_P95_MS, 0.95),
    (StandardMetric.COST_PER_TASK_USD, None),
    (StandardMetric.TOKENS_PER_TASK, None),
    (StandardMetric.STEPS_PER_TASK, None),
    (StandardMetric.TOOL_CALLS_PER_TASK, None),
)


def metric_key(name: str, labels: Mapping[str, str] | None = None) -> str:
    """``task_success_rate`` or ``task_success_rate{suite=smoke}``."""
    if not labels:
        return name
    return name + "{" + ",".join(f"{key}={labels[key]}" for key in sorted(labels)) + "}"


def metric_seed(run_seed: int, key: str) -> int:
    """Seed of one metric's bootstrap, fixed by the run seed and the metric key.

    Raises:
        ValueError: ``run_seed`` is not a non-negative int.
    """
    raw: object = run_seed
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
        raise ValueError("seed must be a non-negative int")
    material = f"agenttrust/metric_ci/v1\n{run_seed}\n{key}".encode()
    return int.from_bytes(hashlib.sha256(material).digest()[:8], "big")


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
    ordered = list(records)
    trials = [record.trial for record in ordered]
    judged = [score.judge for record in ordered for score in record.scores if score.judge]
    return CostSummary(
        usd=sum((trial.cost_usd for trial in trials), start=CostSummary().usd),
        input_tokens=sum(trial.tokens.input_tokens for trial in trials),
        output_tokens=sum(trial.tokens.output_tokens for trial in trials),
        judge_usd=sum((usage.cost_usd for usage in judged), start=CostSummary().usd),
        judge_input_tokens=sum(usage.tokens.input_tokens for usage in judged if usage.cost_usd),
        judge_output_tokens=sum(usage.tokens.output_tokens for usage in judged if usage.cost_usd),
        judgments=len(judged),
    )


def add_cost(cost: CostSummary, record: TrialRecord) -> CostSummary:
    """``cost`` with one more finished trial, judges included."""
    return _sum(cost, cost_summary([record]))


def _sum(first: CostSummary, second: CostSummary) -> CostSummary:
    """The sum of two cost summaries."""
    return CostSummary(
        usd=first.usd + second.usd,
        input_tokens=first.input_tokens + second.input_tokens,
        output_tokens=first.output_tokens + second.output_tokens,
        judge_usd=first.judge_usd + second.judge_usd,
        judge_input_tokens=first.judge_input_tokens + second.judge_input_tokens,
        judge_output_tokens=first.judge_output_tokens + second.judge_output_tokens,
        judgments=first.judgments + second.judgments,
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


def _trial_value(name: StandardMetric) -> Callable[[TrialRecord], float]:
    """The per-trial number behind a task metric. Latencies share one series."""
    if name is StandardMetric.TASK_SUCCESS_RATE:
        return lambda record: float(record.trial.status is TrialStatus.PASSED)
    if name in {StandardMetric.LATENCY_P50_MS, StandardMetric.LATENCY_P95_MS}:
        return lambda record: float(record.trial.latency_ms or 0)
    if name is StandardMetric.COST_PER_TASK_USD:
        return lambda record: float(record.trial.cost_usd)
    if name is StandardMetric.TOKENS_PER_TASK:
        return lambda record: float(
            record.trial.tokens.input_tokens + record.trial.tokens.output_tokens
        )
    if name is StandardMetric.STEPS_PER_TASK:
        return lambda record: _harness_score(record, "steps")
    return lambda record: _harness_score(record, "tool_calls")


def _attach_intervals(
    metrics: dict[str, MetricValue],
    records: Sequence[TrialRecord],
    labels: Mapping[str, str],
    seed: int,
) -> None:
    """Fill ``ci_low``/``ci_high`` for the task metrics of one group.

    The rows are the same ones the gate uses: counted trials, one row per case, cases
    with no counted trial left out. ``task_success_rate`` takes the Wilson interval at
    the effective sample size; the others resample cases with ``metric_seed(seed, key)``.
    """
    # Imported lazily: the experiments package imports this module.
    from agenttrust_core.experiments.metrics import case_rows

    rows_of: dict[str, tuple[tuple[float, ...], ...]] = {}
    for name, fraction in _INTERVALS:
        key = metric_key(name, labels)
        if key not in metrics:
            continue
        kind = "latency" if fraction is not None else name.value
        if kind not in rows_of:
            rows_of[kind] = case_rows(records, _trial_value(name))
        rows = rows_of[kind]
        if len(rows) < 2:
            continue
        if name is StandardMetric.TASK_SUCCESS_RATE:
            interval = clustered_proportion_interval(rows, confidence=DEFAULT_CONFIDENCE)
        else:
            statistic = CaseMean() if fraction is None else CasePercentile(fraction)
            interval = case_bootstrap(
                case_data(rows),
                statistic,
                confidence=DEFAULT_CONFIDENCE,
                resamples=DEFAULT_RESAMPLES,
                seed=metric_seed(seed, key),
            )
        metrics[key] = metrics[key].model_copy(
            update={"ci_low": interval.low, "ci_high": interval.high}
        )


@dataclass(frozen=True, slots=True)
class CaseOutcome:
    """One case, reduced the way ``pass_at_k``, ``pass_pow_k`` and ``flaky_rate`` reduce it.

    ``k`` is every trial of the case. An ``error`` trial does not pass. ``flaky`` is
    ``None`` when the case has fewer than two counted trials (``passed``, ``failed``
    or ``timeout``).
    """

    suite: str
    case_id: str
    any_passed: bool
    """At least one trial passed."""
    all_passed: bool
    """Every trial passed. A failure, timeout or platform error leaves this false."""
    flaky: bool | None
    """Mixed counted outcomes, or ``None`` when fewer than two trials were counted."""


def case_outcomes(records: Sequence[TrialRecord]) -> tuple[CaseOutcome, ...]:
    """One outcome per case, in suite and case order.

    The run metrics and the gate both use this, so a condition with no filter
    reports the same fraction as the run.
    """
    grouped: dict[_CaseKey, list[TrialRecord]] = {}
    for record in records:
        grouped.setdefault((record.trial.suite, record.trial.test_case_id), []).append(record)
    outcomes: list[CaseOutcome] = []
    for suite, case_id in sorted(grouped):
        group = grouped[(suite, case_id)]
        counted = [record for record in group if record.trial.status in _COUNTED]
        flaky: bool | None = None
        if len(counted) >= 2:
            passed = sum(record.trial.status is TrialStatus.PASSED for record in counted)
            flaky = 0 < passed < len(counted)
        outcomes.append(
            CaseOutcome(
                suite=suite,
                case_id=case_id,
                any_passed=any(record.trial.status is TrialStatus.PASSED for record in group),
                all_passed=all(record.trial.status is TrialStatus.PASSED for record in group),
                flaky=flaky,
            )
        )
    return tuple(outcomes)


def _proportion(successes: int, cases: int, labels: Mapping[str, str]) -> MetricValue:
    low, high = wilson_interval(successes, cases, DEFAULT_CONFIDENCE)
    return MetricValue(
        value=successes / cases,
        n=cases,
        ci_low=low,
        ci_high=high,
        labels=dict(labels),
    )


def _case_metrics(
    records: Sequence[TrialRecord], labels: Mapping[str, str]
) -> dict[str, MetricValue]:
    """``pass_at_k``, ``pass_pow_k`` and ``flaky_rate`` over the cases of one group.

    ``k`` is every trial of the case, so pass@k is "any trial passed" and pass^k is
    "every trial passed". A platform error counts as not passed. ``flaky_rate`` is
    the flaky cases among cases with at least two counted trials, and is omitted
    when no case has two.
    """
    outcomes = case_outcomes(records)
    if not outcomes:
        return {}
    metrics = {
        metric_key(StandardMetric.PASS_AT_K, labels): _proportion(
            sum(item.any_passed for item in outcomes), len(outcomes), labels
        ),
        metric_key(StandardMetric.PASS_POW_K, labels): _proportion(
            sum(item.all_passed for item in outcomes), len(outcomes), labels
        ),
    }
    eligible = [item for item in outcomes if item.flaky is not None]
    if eligible:
        metrics[metric_key(StandardMetric.FLAKY_RATE, labels)] = _proportion(
            sum(1 for item in eligible if item.flaky), len(eligible), labels
        )
    return metrics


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


def _by_tag(
    records: Sequence[TrialRecord], tags: Mapping[_CaseKey, Sequence[str]]
) -> list[tuple[str, list[TrialRecord]]]:
    """Records of each tag. A case with several tags contributes all its trials to each."""
    grouped: dict[str, list[TrialRecord]] = {}
    for record in records:
        key = (record.trial.suite, record.trial.test_case_id)
        seen: set[str] = set()
        for tag in tags.get(key, ()):
            if not tag or tag in seen:
                continue
            seen.add(tag)
            grouped.setdefault(tag, []).append(record)
    return [(tag, grouped[tag]) for tag in sorted(grouped)]


def _labeled(
    metrics: dict[str, MetricValue],
    records: Sequence[TrialRecord],
    labels: Mapping[str, str],
    seed: int | None,
) -> None:
    """Task metrics and pass metrics of one suite or tag, with intervals when seeded."""
    metrics.update(_per_task(records, labels))
    metrics.update(_case_metrics(records, labels))
    if seed is not None:
        _attach_intervals(metrics, records, labels, seed)


def aggregate(
    records: Sequence[TrialRecord],
    hooks: Sequence[TrialHook] = (),
    *,
    seed: int | None = None,
    tags: Mapping[tuple[str, str], Sequence[str]] | None = None,
) -> dict[str, MetricValue]:
    """The run metrics: per task (run, suite and tag), violations, findings and hook metrics.

    ``seed`` is the run seed. It gives every task metric a case-bootstrap interval.
    Without it the intervals stay empty, which is how a gate or a comparison reads
    the point estimates. ``pass_at_k``, ``pass_pow_k`` and ``flaky_rate`` are always
    computed: their Wilson intervals do not use the seed. ``tags`` maps
    ``(suite, case id)`` to the case's tags; a case listed under two tags counts in both.

    Raises:
        ValueError: a hook returns a metric that the harness already computes, or
            ``seed`` is not a non-negative int.
    """
    clean = [record for record in records if record.trial.campaign is None]
    metrics = _per_task(clean, {})
    metrics.update(_case_metrics(clean, {}))
    if seed is not None:
        _attach_intervals(metrics, clean, {}, seed)
    for suite in sorted({record.trial.suite for record in clean}):
        suite_records = [record for record in clean if record.trial.suite == suite]
        _labeled(metrics, suite_records, {"suite": suite}, seed)
    for tag, tagged in _by_tag(clean, tags or {}):
        _labeled(metrics, tagged, {"tag": tag}, seed)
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
        for key, value in hook.metrics(records, seed=seed).items():
            if key in metrics:
                raise ValueError(
                    f"hook '{hook.id}' returned metric '{key}', which the harness computes"
                )
            metrics[key] = value
    return metrics
