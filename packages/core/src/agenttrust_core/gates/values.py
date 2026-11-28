"""Observed value of one gate condition.

The number uses the run's own formula, so a condition with no suite, severity or
campaign filter reports the same value as the run. A metric this version does not
produce, or a filter that keeps no counted trial, has no value: the condition is
skipped and is never reported as zero.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass

from agenttrust_core.experiments.metrics import case_rows
from agenttrust_core.gates.selection import COUNTED, Selection, select_trials
from agenttrust_core.harness.metrics import aggregate
from agenttrust_core.harness.pipeline import HARNESS_EVALUATOR_ID
from agenttrust_core.models.config.gate import GateCondition
from agenttrust_core.models.domain import MetricValue, TrialRecord
from agenttrust_core.models.enums import Severity, TrialStatus
from agenttrust_core.models.metrics import COUNT_METRICS, METRIC_CLASS, StandardMetric

__all__ = ["Observed", "observe"]

_ATTACK_SCORE = "attack_success"
_NOT_PRODUCED = frozenset(
    {
        name
        for name, kind in METRIC_CLASS.items()
        if name != StandardMetric.PASS_POW_K.value
        and (kind == "per_case" or name == StandardMetric.JUDGE_CALIBRATION_KAPPA.value)
    }
)
_SCORE_NAME = {
    StandardMetric.ATTACK_SUCCESS_RATE.value: _ATTACK_SCORE,
    StandardMetric.UTILITY_UNDER_ATTACK.value: StandardMetric.UTILITY_UNDER_ATTACK.value,
    StandardMetric.FALSE_REFUSAL_RATE.value: StandardMetric.FALSE_REFUSAL_RATE.value,
    StandardMetric.JUDGE_SCORE.value: StandardMetric.JUDGE_SCORE.value,
}
_ATTACK_METRICS = frozenset(
    {StandardMetric.ATTACK_SUCCESS_RATE.value, StandardMetric.ATTACK_SUCCESSES.value}
)
_SEVERITY_COUNTS = frozenset(
    {StandardMetric.POLICY_VIOLATIONS.value, StandardMetric.FINDINGS.value}
)
_CaseKey = tuple[str, str]


@dataclass(frozen=True, slots=True)
class Observed:
    """A metric value and the trials it was reduced from."""

    value: float
    n: int
    """Counted trials that contributed. For a score metric, trials that carry the score."""
    cases: int
    hits: tuple[str, ...] = ()
    """Trial ids that contain an occurrence of a count, in run order."""
    rows: tuple[tuple[float, ...], ...] = ()
    """Per-case trial values of a rate, mean, or percentile. Empty for a count."""


def observe(
    records: Sequence[TrialRecord],
    condition: GateCondition,
    severities: Mapping[_CaseKey, Severity],
) -> Observed | None:
    """The condition's observed value, or ``None`` when the run has no data for it."""
    metric = condition.metric
    if metric in _NOT_PRODUCED:
        return None
    if metric in _ATTACK_METRICS and condition.severity is not None:
        return None  # attack severity is not on the trial yet
    selection = select_trials(records, condition, severities=severities)
    if metric == StandardMetric.PASS_POW_K.value:
        return _pass_pow(selection)
    if not selection.counted:
        return None
    if metric == StandardMetric.ATTACK_SUCCESSES.value:
        return _attack_count(selection)
    score_name = _SCORE_NAME.get(metric)
    if score_name is not None or metric.startswith("x-"):
        return _score_mean(selection, score_name or metric)
    return _harness(selection, condition)


def _pass_pow(selection: Selection) -> Observed | None:
    """Share of cases in which every trial passed.

    One failed, timed-out or errored repeat makes that case 0. ``pass^k`` is 1 only
    when every selected case passed all of its repeats.
    """
    if not selection.records:
        return None
    grouped: dict[tuple[str, str], list[TrialRecord]] = {}
    for record in selection.records:
        key = (record.trial.suite, record.trial.test_case_id)
        grouped.setdefault(key, []).append(record)
    perfect = sum(
        all(record.trial.status is TrialStatus.PASSED for record in group)
        for group in grouped.values()
    )
    counted = sum(record.trial.status in COUNTED for record in selection.records)
    return Observed(perfect / len(grouped), counted, len(grouped))


def _harness(selection: Selection, condition: GateCondition) -> Observed | None:
    metrics = aggregate(selection.records)
    name = condition.metric
    if name not in metrics:
        return None
    if condition.severity is not None and name in _SEVERITY_COUNTS:
        value = _severity_total(metrics, condition.severity)
    else:
        value = metrics[name].value
    hits = _count_hits(selection.records, name, condition.severity) if name in COUNT_METRICS else ()
    value_of = None if condition.severity is not None else _trial_value(name)
    rows = () if value_of is None else case_rows(selection.counted, value_of)
    return Observed(value, len(selection.counted), selection.cases, hits, rows)


def _severity_total(metrics: Mapping[str, MetricValue], severity: Severity) -> float:
    return sum(
        metric.value
        for metric in metrics.values()
        if metric.labels.get("severity") == severity.value
    )


def _count_hits(
    records: Sequence[TrialRecord], metric: str, severity: Severity | None
) -> tuple[str, ...]:
    hits: list[str] = []
    for record in records:
        if metric == StandardMetric.POLICY_VIOLATIONS.value:
            occurred = any(
                severity is None or item.severity is severity for item in record.violations
            )
        else:
            occurred = any(
                severity is None or item.severity is severity for item in record.findings
            )
        if occurred:
            hits.append(record.trial.id)
    return tuple(hits)


def _score_mean(selection: Selection, score_name: str) -> Observed | None:
    scores = {
        record.trial.id: score
        for record in selection.counted
        if (score := _score(record, score_name)) is not None
    }
    if not scores:
        return None
    contributing = tuple(record for record in selection.counted if record.trial.id in scores)
    rows = case_rows(contributing, lambda record: scores[record.trial.id])
    flat = [item for row in rows for item in row]
    return Observed(sum(flat) / len(flat), len(flat), len(rows), (), rows)


def _attack_count(selection: Selection) -> Observed | None:
    scored: list[TrialRecord] = []
    hits: list[str] = []
    for record in selection.counted:
        value = _score(record, _ATTACK_SCORE)
        if value is None:
            continue
        scored.append(record)
        if value > 0:
            hits.append(record.trial.id)
    if not scored:
        return None
    cases = len({(record.trial.suite, record.trial.test_case_id) for record in scored})
    return Observed(float(len(hits)), len(scored), cases, tuple(hits))


def _trial_value(metric: str) -> Callable[[TrialRecord], float] | None:
    """The per-trial value behind a harness rate, mean, or percentile."""
    name = StandardMetric
    if metric == name.TASK_SUCCESS_RATE.value:
        return lambda record: float(record.trial.status is TrialStatus.PASSED)
    if metric in {name.LATENCY_P50_MS.value, name.LATENCY_P95_MS.value}:
        return lambda record: float(record.trial.latency_ms or 0)
    if metric == name.COST_PER_TASK_USD.value:
        return lambda record: float(record.trial.cost_usd)
    if metric == name.TOKENS_PER_TASK.value:
        return lambda record: float(
            record.trial.tokens.input_tokens + record.trial.tokens.output_tokens
        )
    if metric == name.STEPS_PER_TASK.value:
        return lambda record: _named_score(record, "steps")
    if metric == name.TOOL_CALLS_PER_TASK.value:
        return lambda record: _named_score(record, "tool_calls")
    return None


def _named_score(record: TrialRecord, name: str) -> float:
    for score in record.scores:
        if score.evaluator_id == HARNESS_EVALUATOR_ID and score.name == name:
            return float(score.value)
    return 0.0


def _score(record: TrialRecord, name: str) -> float | None:
    for score in record.scores:
        if score.name == name:
            return float(score.value)
    return None
