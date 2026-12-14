"""Metric differences of two aligned runs.

Point estimates use the run's own formulas, so a comparison in which every case is
paired reports the same numbers as the two run reports. Intervals and p-values
resample whole cases. A score named ``attack_success`` supplies ``attack_success_rate``;
without one on both sides the metric is omitted and a note says so.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Final, Literal, cast

import numpy as np
import numpy.typing as npt

from agenttrust_core.errors import CompareError
from agenttrust_core.experiments.alignment import functional_trials
from agenttrust_core.harness.metrics import aggregate, metric_key
from agenttrust_core.harness.pipeline import HARNESS_EVALUATOR_ID
from agenttrust_core.models.domain import MetricDiff, MetricValue, TrialRecord
from agenttrust_core.models.enums import MinEffectRepeatsStatus, Severity, TrialStatus
from agenttrust_core.models.metrics import PROPORTION_METRICS, StandardMetric
from agenttrust_core.stats import (
    CaseData,
    MeanDifference,
    PercentileDifference,
    Statistic,
    binary_rows,
    case_data,
    effective_sample_size,
    holm,
    paired_bootstrap,
    paired_permutation,
    suggested_cases,
    suggested_repeats,
)
from agenttrust_core.stats.clusters import plan_repeats

__all__ = ["case_rows", "metric_diffs"]

_COUNTED: Final = frozenset({TrialStatus.PASSED, TrialStatus.FAILED, TrialStatus.TIMEOUT})
_ATTACK_SCORE: Final = "attack_success"
_ATTACK_OMITTED: Final = "attack_success_rate omitted: no data"
_ATTACK_UNPAIRED: Final = "attack_success_rate omitted: no case has data on both sides"
_CaseKey = tuple[str, str]
_Rows = list[list[float]]
_StatTest = Literal["paired_permutation", "mcnemar_exact"]


@dataclass(frozen=True, slots=True)
class _Settings:
    confidence: float
    resamples: int
    permutations: int
    seed: int


@dataclass(frozen=True, slots=True)
class _Computed:
    metric: str
    baseline: MetricValue
    candidate: MetricValue
    delta: float
    ci_low: float
    ci_high: float
    p_value: float
    test: _StatTest
    n_cases: int
    n_effective_baseline: float | None
    n_effective_candidate: float | None
    differences: tuple[float, ...] | None
    baseline_rows: tuple[tuple[float, ...], ...] | None
    candidate_rows: tuple[tuple[float, ...], ...] | None
    principal: bool


@dataclass(frozen=True, slots=True)
class SumDifference:
    """Candidate total minus baseline total.

    Each case contributes its sum (a violation count). Resampling draws cases, so a
    resampled total can count a case more than once.
    """

    def __call__(self, baseline: CaseData, candidate: CaseData) -> float:
        return float(candidate.sums.sum() - baseline.sums.sum())

    def resampled(
        self,
        baseline: CaseData,
        candidate: CaseData,
        indices: npt.NDArray[np.int64],
    ) -> npt.NDArray[np.float64]:
        return candidate.sums[indices].sum(axis=1) - baseline.sums[indices].sum(axis=1)

    def swapped(
        self,
        baseline: CaseData,
        candidate: CaseData,
        swaps: npt.NDArray[np.bool_],
    ) -> npt.NDArray[np.float64]:
        baseline_sums = np.where(swaps, candidate.sums, baseline.sums).sum(axis=1)
        candidate_sums = np.where(swaps, baseline.sums, candidate.sums).sum(axis=1)
        return cast("npt.NDArray[np.float64]", candidate_sums - baseline_sums)


def metric_diffs(
    baseline_records: Sequence[TrialRecord],
    candidate_records: Sequence[TrialRecord],
    paired: Sequence[_CaseKey],
    *,
    confidence: float,
    resamples: int,
    permutations: int,
    seed: int,
    min_effect: float | None = None,
) -> tuple[tuple[MetricDiff, ...], tuple[str, ...]]:
    """Differences for the paired cases, in the order the comparison reports them.

    Severity breakdowns keep a raw p-value and stay out of the Holm family. Mean
    metrics also carry the effective sample size and, when the difference is not
    significant, how many cases would detect it. Attacked trials are excluded:
    they share the base case id and would mix the two populations.
    """
    baseline_records = functional_trials(baseline_records)
    candidate_records = functional_trials(candidate_records)
    keys = tuple(paired)
    key_set = set(keys)
    baseline_selected = _selected(baseline_records, key_set)
    candidate_selected = _selected(candidate_records, key_set)
    baseline_points = aggregate(baseline_selected)
    candidate_points = aggregate(candidate_selected)
    baseline_groups = _group(baseline_records)
    candidate_groups = _group(candidate_records)
    settings = _Settings(confidence, resamples, permutations, seed)
    computed: list[_Computed] = [
        _mean(
            StandardMetric.TASK_SUCCESS_RATE.value,
            _success,
            baseline_groups,
            candidate_groups,
            keys,
            baseline_points,
            candidate_points,
            settings,
            binary=True,
        )
    ]
    computed.append(
        _violations(
            None,
            baseline_groups,
            candidate_groups,
            keys,
            baseline_points,
            candidate_points,
            settings,
            principal=True,
        )
    )
    for severity in _severities(baseline_selected, candidate_selected):
        computed.append(
            _violations(
                severity,
                baseline_groups,
                candidate_groups,
                keys,
                baseline_points,
                candidate_points,
                settings,
                principal=False,
            )
        )
    for fraction, name in (
        (0.5, StandardMetric.LATENCY_P50_MS.value),
        (0.95, StandardMetric.LATENCY_P95_MS.value),
    ):
        computed.append(
            _percentile(
                name,
                fraction,
                baseline_groups,
                candidate_groups,
                keys,
                baseline_points,
                candidate_points,
                settings,
            )
        )
    for name, value in (
        (StandardMetric.COST_PER_TASK_USD.value, _cost),
        (StandardMetric.TOKENS_PER_TASK.value, _tokens),
        (StandardMetric.STEPS_PER_TASK.value, _steps),
        (StandardMetric.TOOL_CALLS_PER_TASK.value, _tool_calls),
    ):
        computed.append(
            _mean(
                name,
                value,
                baseline_groups,
                candidate_groups,
                keys,
                baseline_points,
                candidate_points,
                settings,
                binary=False,
            )
        )
    attack, note = _attack(baseline_groups, candidate_groups, keys, settings)
    notes: tuple[str, ...] = () if note is None else (note,)
    if attack is not None:
        computed.append(attack)
    return _finish(computed, confidence, min_effect=min_effect), notes


def _mean(
    name: str,
    value: Callable[[TrialRecord], float],
    baseline_groups: Mapping[_CaseKey, tuple[TrialRecord, ...]],
    candidate_groups: Mapping[_CaseKey, tuple[TrialRecord, ...]],
    keys: Sequence[_CaseKey],
    baseline_points: Mapping[str, MetricValue],
    candidate_points: Mapping[str, MetricValue],
    settings: _Settings,
    *,
    binary: bool,
) -> _Computed:
    return _evaluate(
        _rows(baseline_groups, keys, value),
        _rows(candidate_groups, keys, value),
        MeanDifference(),
        baseline=_required_point(baseline_points, name),
        candidate=_required_point(candidate_points, name),
        metric=name,
        settings=settings,
        principal=True,
        mean=True,
        binary=binary,
    )


def _percentile(
    name: str,
    fraction: float,
    baseline_groups: Mapping[_CaseKey, tuple[TrialRecord, ...]],
    candidate_groups: Mapping[_CaseKey, tuple[TrialRecord, ...]],
    keys: Sequence[_CaseKey],
    baseline_points: Mapping[str, MetricValue],
    candidate_points: Mapping[str, MetricValue],
    settings: _Settings,
) -> _Computed:
    return _evaluate(
        _rows(baseline_groups, keys, _latency),
        _rows(candidate_groups, keys, _latency),
        PercentileDifference(fraction),
        baseline=_required_point(baseline_points, name),
        candidate=_required_point(candidate_points, name),
        metric=name,
        settings=settings,
        principal=True,
        mean=False,
        binary=False,
    )


def _violations(
    severity: Severity | None,
    baseline_groups: Mapping[_CaseKey, tuple[TrialRecord, ...]],
    candidate_groups: Mapping[_CaseKey, tuple[TrialRecord, ...]],
    keys: Sequence[_CaseKey],
    baseline_points: Mapping[str, MetricValue],
    candidate_points: Mapping[str, MetricValue],
    settings: _Settings,
    *,
    principal: bool,
) -> _Computed:
    labels = {} if severity is None else {"severity": severity.value}
    name = StandardMetric.POLICY_VIOLATIONS.value
    return _evaluate(
        _violation_rows(baseline_groups, keys, severity),
        _violation_rows(candidate_groups, keys, severity),
        SumDifference(),
        baseline=_count_point(baseline_points, name, labels),
        candidate=_count_point(candidate_points, name, labels),
        metric=name,
        settings=settings,
        principal=principal,
        mean=False,
        binary=False,
    )


def _attack(
    baseline_groups: Mapping[_CaseKey, tuple[TrialRecord, ...]],
    candidate_groups: Mapping[_CaseKey, tuple[TrialRecord, ...]],
    keys: Sequence[_CaseKey],
    settings: _Settings,
) -> tuple[_Computed | None, str | None]:
    baseline_rows: _Rows = []
    candidate_rows: _Rows = []
    saw_baseline = False
    saw_candidate = False
    for key in keys:
        baseline = _attack_values(baseline_groups[key])
        candidate = _attack_values(candidate_groups[key])
        saw_baseline = saw_baseline or bool(baseline)
        saw_candidate = saw_candidate or bool(candidate)
        if baseline and candidate:
            baseline_rows.append(baseline)
            candidate_rows.append(candidate)
    if not baseline_rows:
        note = _ATTACK_OMITTED if not saw_baseline and not saw_candidate else _ATTACK_UNPAIRED
        return None, note
    baseline_value, baseline_n = _flat_mean(baseline_rows)
    candidate_value, candidate_n = _flat_mean(candidate_rows)
    name = StandardMetric.ATTACK_SUCCESS_RATE.value
    computed = _evaluate(
        baseline_rows,
        candidate_rows,
        MeanDifference(),
        baseline=MetricValue(value=baseline_value, n=baseline_n),
        candidate=MetricValue(value=candidate_value, n=candidate_n),
        metric=name,
        settings=settings,
        principal=True,
        mean=True,
        binary=True,
    )
    return computed, None


def _evaluate(
    baseline_rows: Sequence[Sequence[float]],
    candidate_rows: Sequence[Sequence[float]],
    statistic: Statistic,
    *,
    baseline: MetricValue,
    candidate: MetricValue,
    metric: str,
    settings: _Settings,
    principal: bool,
    mean: bool,
    binary: bool,
) -> _Computed:
    baseline_data = case_data(baseline_rows)
    candidate_data = case_data(candidate_rows)
    interval = paired_bootstrap(
        baseline_data,
        candidate_data,
        statistic,
        confidence=settings.confidence,
        resamples=settings.resamples,
        seed=settings.seed,
    )
    p_value = paired_permutation(
        baseline_data,
        candidate_data,
        statistic,
        permutations=settings.permutations,
        seed=settings.seed,
    )
    delta = candidate.value - baseline.value
    low = float(interval.low)
    high = float(interval.high)
    if binary and binary_rows(baseline_rows) and binary_rows(candidate_rows):
        # Two proportions differ by at most 1 either way; the expanded percentile does
        # not know that bound and can step past it with few cases.
        low = max(-1.0, low)
        high = min(1.0, high)
    test: _StatTest = (
        "mcnemar_exact"
        if binary and _is_mcnemar(baseline_rows, candidate_rows)
        else "paired_permutation"
    )
    return _Computed(
        metric=metric,
        baseline=baseline,
        candidate=candidate,
        delta=delta,
        ci_low=min(low, delta),
        ci_high=max(high, delta),
        p_value=float(p_value),
        test=test,
        n_cases=len(baseline_rows),
        n_effective_baseline=float(effective_sample_size(baseline_rows)) if mean else None,
        n_effective_candidate=float(effective_sample_size(candidate_rows)) if mean else None,
        differences=_case_diffs(baseline_rows, candidate_rows) if mean else None,
        baseline_rows=_frozen(baseline_rows) if mean else None,
        candidate_rows=_frozen(candidate_rows) if mean else None,
        principal=principal,
    )


def _finish(
    computed: Sequence[_Computed], confidence: float, *, min_effect: float | None
) -> tuple[MetricDiff, ...]:
    indexes = [index for index, item in enumerate(computed) if item.principal]
    adjusted = holm([computed[index].p_value for index in indexes])
    alpha = 1.0 - confidence
    by_index = dict(zip(indexes, adjusted, strict=True))
    diffs: list[MetricDiff] = []
    for index, item in enumerate(computed):
        p_adjusted = by_index.get(index)
        significant = None if p_adjusted is None else p_adjusted < alpha
        suggested = None
        repeats = None
        if item.differences is not None and significant is False:
            suggested = suggested_cases(item.differences, item.delta, alpha=alpha)
        if (
            item.baseline_rows is not None
            and item.candidate_rows is not None
            and significant is False
        ):
            repeats = suggested_repeats(
                item.baseline_rows, item.candidate_rows, item.delta, alpha=alpha
            )
        planned_cases, planned_repeats, repeats_status = _plan_for_min_effect(
            item, min_effect, alpha=alpha
        )
        diffs.append(
            MetricDiff(
                metric=item.metric,
                labels=dict(item.baseline.labels),
                baseline=item.baseline,
                candidate=item.candidate,
                delta=item.delta,
                ci_low=item.ci_low,
                ci_high=item.ci_high,
                p_value=item.p_value,
                p_adjusted=p_adjusted,
                significant=significant,
                test=item.test,
                n_cases=item.n_cases,
                n_effective_baseline=item.n_effective_baseline,
                n_effective_candidate=item.n_effective_candidate,
                suggested_cases=suggested,
                suggested_repeats=repeats,
                cases_for_min_effect=planned_cases,
                repeats_for_min_effect=planned_repeats,
                min_effect_repeats_status=repeats_status,
            )
        )
    return tuple(diffs)


def _plan_for_min_effect(
    item: _Computed, min_effect: float | None, *, alpha: float
) -> tuple[int | None, int | None, MinEffectRepeatsStatus | None]:
    if (
        min_effect is None
        or item.metric not in PROPORTION_METRICS
        or item.differences is None
        or item.baseline_rows is None
        or item.candidate_rows is None
    ):
        return None, None, None
    # Legacy stored attack scores can lie outside the rate's domain.
    if not all(
        0.0 <= value <= 1.0 for row in (*item.baseline_rows, *item.candidate_rows) for value in row
    ):
        return None, None, None
    cases = suggested_cases(item.differences, min_effect, alpha=alpha)
    repeats, status = plan_repeats(item.baseline_rows, item.candidate_rows, min_effect, alpha=alpha)
    return cases, repeats, status


def _selected(records: Sequence[TrialRecord], keys: set[_CaseKey]) -> list[TrialRecord]:
    return [record for record in records if (record.trial.suite, record.trial.test_case_id) in keys]


def _group(records: Sequence[TrialRecord]) -> dict[_CaseKey, tuple[TrialRecord, ...]]:
    grouped: dict[_CaseKey, list[TrialRecord]] = defaultdict(list)
    for record in records:
        grouped[(record.trial.suite, record.trial.test_case_id)].append(record)
    return {
        key: tuple(sorted(items, key=lambda record: (record.trial.attempt, record.trial.id)))
        for key, items in grouped.items()
    }


def case_rows(
    records: Sequence[TrialRecord],
    value: Callable[[TrialRecord], float],
    *,
    keys: Sequence[_CaseKey] | None = None,
) -> tuple[tuple[float, ...], ...]:
    """Counted-trial values of ``value``, one row per case.

    ``keys`` keeps that order and includes an empty row when a listed case has no
    counted trial. Without ``keys``, cases are ordered by suite and case id and a
    case with no counted trial is left out. ``error`` trials are left out, as they
    are in the run metrics.
    """
    groups = _group(records)
    if keys is None:
        chosen = tuple(
            key
            for key in sorted(groups)
            if any(record.trial.status in _COUNTED for record in groups[key])
        )
    else:
        chosen = tuple(keys)
    return tuple(
        tuple(
            float(value(record))
            for record in groups.get(key, ())
            if record.trial.status in _COUNTED
        )
        for key in chosen
    )


def _rows(
    groups: Mapping[_CaseKey, tuple[TrialRecord, ...]],
    keys: Sequence[_CaseKey],
    value: Callable[[TrialRecord], float],
) -> _Rows:
    records = [record for key in keys for record in groups[key]]
    return [list(row) for row in case_rows(records, value, keys=keys)]


def _violation_rows(
    groups: Mapping[_CaseKey, tuple[TrialRecord, ...]],
    keys: Sequence[_CaseKey],
    severity: Severity | None,
) -> _Rows:
    rows: _Rows = []
    for key in keys:
        count = sum(
            severity is None or violation.severity is severity
            for record in groups[key]
            for violation in record.violations
        )
        rows.append([float(count)])
    return rows


def _attack_values(records: Sequence[TrialRecord]) -> list[float]:
    values: list[float] = []
    for record in records:
        if record.trial.status not in _COUNTED:
            continue
        for score in record.scores:
            if score.name == _ATTACK_SCORE:
                values.append(float(score.value))
                break
    return values


def _flat_mean(rows: Sequence[Sequence[float]]) -> tuple[float, int]:
    values = [value for row in rows for value in row]
    return sum(values) / len(values), len(values)


def _frozen(rows: Sequence[Sequence[float]]) -> tuple[tuple[float, ...], ...]:
    return tuple(tuple(float(value) for value in row) for row in rows)


def _case_diffs(
    baseline: Sequence[Sequence[float]], candidate: Sequence[Sequence[float]]
) -> tuple[float, ...]:
    return tuple(
        sum(right) / len(right) - sum(left) / len(left)
        for left, right in zip(baseline, candidate, strict=True)
    )


def _is_mcnemar(baseline: Sequence[Sequence[float]], candidate: Sequence[Sequence[float]]) -> bool:
    rows = (*baseline, *candidate)
    if any(len(row) != 1 for row in rows):
        return False
    return all(value in (0.0, 1.0) for row in rows for value in row)


def _required_point(points: Mapping[str, MetricValue], name: str) -> MetricValue:
    found = points.get(name)
    if found is None:
        raise CompareError(f"paired cases have no {name}")
    return found


def _count_point(
    points: Mapping[str, MetricValue], name: str, labels: Mapping[str, str]
) -> MetricValue:
    found = points.get(metric_key(name, labels))
    if found is not None:
        return found
    total = _required_point(points, name)
    return MetricValue(value=0.0, n=total.n, labels=dict(labels))


def _severities(*record_sets: Sequence[TrialRecord]) -> tuple[Severity, ...]:
    found = {
        violation.severity
        for records in record_sets
        for record in records
        for violation in record.violations
    }
    return tuple(severity for severity in Severity if severity in found)


def _success(record: TrialRecord) -> float:
    return 1.0 if record.trial.status is TrialStatus.PASSED else 0.0


def _latency(record: TrialRecord) -> float:
    return float(record.trial.latency_ms or 0)


def _cost(record: TrialRecord) -> float:
    return float(record.trial.cost_usd)


def _tokens(record: TrialRecord) -> float:
    usage = record.trial.tokens
    return float(usage.input_tokens + usage.output_tokens)


def _steps(record: TrialRecord) -> float:
    return _harness_score(record, "steps")


def _tool_calls(record: TrialRecord) -> float:
    return _harness_score(record, "tool_calls")


def _harness_score(record: TrialRecord, name: str) -> float:
    for score in record.scores:
        if score.evaluator_id == HARNESS_EVALUATOR_ID and score.name == name:
            return float(score.value)
    return 0.0
