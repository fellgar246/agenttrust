"""Baseline conditions, translated from a stored comparison.

``compare: baseline`` resolves the gate's baseline (or the run id a fresh baseline
already produced), stores one experiment and reads the regression off that
comparison. A filter narrows the paired cases before the difference is computed.
A metric with no declared direction cannot be compared.
"""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final, Literal

from agenttrust_core.errors import CompareError, GateCheckError
from agenttrust_core.experiments import CompareOptions, compare_runs
from agenttrust_core.experiments.baseline import stored_baseline_warnings
from agenttrust_core.experiments.cases import suite_severities
from agenttrust_core.experiments.metrics import metric_diffs
from agenttrust_core.experiments.refs import resolve_run_ref
from agenttrust_core.gates.rules import (
    decide_regression,
    describe,
    expected_text,
    no_data_reason,
)
from agenttrust_core.gates.selection import (
    QUARANTINE_NO_CASES,
    excludes_quarantine,
    recorded_campaign,
)
from agenttrust_core.models.config.gate import BaselineCondition, GateFile
from agenttrust_core.models.config.quarantine import CaseKey
from agenttrust_core.models.domain import (
    ConditionResult,
    Experiment,
    MetricDiff,
    MetricValue,
    RunManifest,
    TrialRecord,
)
from agenttrust_core.models.enums import ConditionOutcome, Severity
from agenttrust_core.models.metrics import METRIC_DIRECTION, StandardMetric
from agenttrust_core.store.base import ResultStore
from agenttrust_core.store.status import unfinished_reason

__all__ = ["BaselineView", "evaluate_relative", "prepare_baseline"]

_FRESH_AGE_DAYS: Final = 10**9
"""Large enough that a fresh baseline is not warned about for being old."""
_CaseKey = tuple[str, str]
_Mode = Literal["interval", "point"]


@dataclass(frozen=True, slots=True)
class BaselineView:
    """The comparison a gate's baseline conditions share."""

    experiment: Experiment
    baseline: RunManifest
    candidate: RunManifest
    baseline_trials: tuple[TrialRecord, ...]
    candidate_trials: tuple[TrialRecord, ...]
    severities: Mapping[_CaseKey, Severity]
    warnings: tuple[str, ...]
    critical_cases: frozenset[CaseKey] = frozenset()


def prepare_baseline(
    store: ResultStore,
    gate: GateFile,
    candidate: RunManifest,
    candidate_trials: Sequence[TrialRecord],
    *,
    baseline_ref: str | None,
    baseline_run_id: str | None,
    resamples: int,
    permutations: int,
) -> BaselineView:
    """Resolve the baseline, reuse or store the experiment, and collect age warnings.

    Raises:
        GateCheckError: the baseline is missing, not completed, shares no case, or a
            compared metric has no declared direction.
        RunNotFoundError: the baseline id is not in the store.
    """
    _require_directions(gate)
    baseline_id = _resolve(store, gate, baseline_ref, baseline_run_id)
    if baseline_id == candidate.run.id:
        raise GateCheckError("a run cannot be compared with itself")
    baseline = store.get_run(baseline_id)
    _require_completed(baseline)
    baseline_trials = tuple(store.iter_trials(baseline_id))
    confidence = _confidence(gate)
    experiment = _experiment(
        store,
        baseline_id,
        candidate.run.id,
        confidence=confidence,
        resamples=resamples,
        permutations=permutations,
        max_age_days=gate.max_baseline_age_days
        if gate.baseline_mode == "stored"
        else _FRESH_AGE_DAYS,
    )
    warnings: tuple[str, ...] = ()
    if gate.baseline_mode == "stored":
        warnings = stored_baseline_warnings(
            baseline, candidate, max_age_days=gate.max_baseline_age_days
        )
    severities = suite_severities(store, (candidate, baseline))
    critical: set[CaseKey] = set()
    if candidate.run.quarantine:
        critical = {
            key
            for manifest in (candidate, baseline)
            for key, severity in suite_severities(store, (manifest,)).items()
            if severity is Severity.CRITICAL
        }
    return BaselineView(
        experiment=experiment,
        baseline=baseline,
        candidate=candidate,
        baseline_trials=baseline_trials,
        candidate_trials=tuple(candidate_trials),
        severities=severities,
        critical_cases=frozenset(critical),
        warnings=warnings,
    )


def evaluate_relative(
    condition: BaselineCondition,
    view: BaselineView,
    *,
    decision_mode: _Mode,
    resamples: int,
    permutations: int,
    excluded: tuple[CaseKey, ...] = (),
) -> ConditionResult:
    """One ``compare: baseline`` condition. ``observed`` is the regression, not the rate."""
    expected = expected_text(condition)
    evidence = (f"run:{view.candidate.run.id}", f"experiment:{view.experiment.id}")
    direction = METRIC_DIRECTION.get(condition.metric)
    if direction is None:  # prepare_baseline already rejects this
        raise GateCheckError(
            f"condition '{condition.id}' compares '{condition.metric}' against the baseline, "
            "but that metric has no declared direction"
        )
    diff = _diff_for(
        condition, view, resamples=resamples, permutations=permutations, excluded=excluded
    )
    if diff is None:
        return ConditionResult(
            id=condition.id,
            expected=expected,
            outcome=ConditionOutcome.SKIPPED,
            reason=(
                QUARANTINE_NO_CASES
                if excluded and len(excluded) == len(_keys(condition, view))
                else no_data_reason(condition.metric)
            ),
            evidence_refs=evidence,
        )
    regression, low, high = _regression(diff, direction)
    p_value = diff.p_adjusted if diff.p_adjusted is not None else diff.p_value
    outcome, note = decide_regression(
        regression,
        low=low,
        high=high,
        max_regression=condition.max_regression,
        decision_mode=decision_mode,
        p_value=p_value,
        significance=condition.significance,
        on_not_significant=condition.on_not_significant,
    )
    n = diff.candidate.n if diff.candidate.n is not None else 0
    return ConditionResult(
        id=condition.id,
        observed=regression,
        expected=expected,
        ci_low=low,
        ci_high=high,
        n=n,
        outcome=outcome,
        reason=describe(regression, expected, n, diff.n_cases, note),
        evidence_refs=evidence,
    )


def _require_directions(gate: GateFile) -> None:
    for condition in gate.conditions:
        if not isinstance(condition, BaselineCondition):
            continue
        if condition.metric not in METRIC_DIRECTION:
            raise GateCheckError(
                f"condition '{condition.id}' compares '{condition.metric}' against the baseline, "
                "but that metric has no declared direction"
            )


def _resolve(
    store: ResultStore,
    gate: GateFile,
    baseline_ref: str | None,
    baseline_run_id: str | None,
) -> str:
    if gate.baseline_mode == "fresh":
        if baseline_run_id is None:
            raise GateCheckError("a fresh baseline has to be executed before this check")
        return baseline_run_id
    if baseline_run_id is not None:
        return baseline_run_id
    ref = baseline_ref or gate.baseline
    if ref is None:
        raise GateCheckError("the gate sets no baseline")
    try:
        return resolve_run_ref(store, ref)
    except CompareError as error:
        raise GateCheckError(str(error)) from error


def _require_completed(manifest: RunManifest) -> None:
    reason = unfinished_reason(manifest.run, requirement="only a completed run can be a baseline")
    if reason is not None:
        raise GateCheckError(reason)


def _confidence(gate: GateFile) -> float:
    significances = {
        condition.significance
        for condition in gate.conditions
        if isinstance(condition, BaselineCondition)
    }
    if len(significances) == 1:
        return 1.0 - next(iter(significances))
    return gate.confidence


def _experiment(
    store: ResultStore,
    baseline_id: str,
    candidate_id: str,
    *,
    confidence: float,
    resamples: int,
    permutations: int,
    max_age_days: int,
) -> Experiment:
    found = _reusable(
        store,
        baseline_id,
        candidate_id,
        confidence=confidence,
        resamples=resamples,
        permutations=permutations,
    )
    if found is not None:
        return found
    try:
        return compare_runs(
            store,
            baseline_id,
            (candidate_id,),
            CompareOptions(
                confidence=confidence,
                resamples=resamples,
                permutations=permutations,
                baseline_mode="stored",
                max_age_days=max_age_days,
            ),
        )
    except CompareError as error:
        raise GateCheckError(str(error)) from error


def _reusable(
    store: ResultStore,
    baseline_id: str,
    candidate_id: str,
    *,
    confidence: float,
    resamples: int,
    permutations: int,
) -> Experiment | None:
    for experiment in store.list_experiments(limit=200):
        if experiment.baseline_run_id != baseline_id or len(experiment.comparisons) != 1:
            continue
        comparison = experiment.comparisons[0]
        if comparison.candidate_run_id != candidate_id:
            continue
        method = experiment.method
        if method.resamples != resamples or method.permutations != permutations:
            continue
        if math.isclose(experiment.confidence, confidence):
            return experiment
    return None


def relative_exclusions(condition: BaselineCondition, view: BaselineView) -> tuple[CaseKey, ...]:
    entries = view.candidate.run.quarantine
    if not entries or not excludes_quarantine(condition):
        return ()
    keys = {entry.case_key for entry in entries} - view.critical_cases
    return tuple(sorted(keys.intersection(_keys(condition, view))))


def _diff_for(
    condition: BaselineCondition,
    view: BaselineView,
    *,
    resamples: int,
    permutations: int,
    excluded: tuple[CaseKey, ...],
) -> MetricDiff | None:
    keys = tuple(key for key in _keys(condition, view) if key not in excluded)
    if not keys:
        return None
    confidence = 1.0 - condition.significance
    experiment = view.experiment
    comparison = experiment.comparisons[0]
    filtered = (
        condition.suite is not None
        or condition.case_severity is not None
        or condition.campaign is not None
    )
    same_settings = (
        math.isclose(experiment.confidence, confidence)
        and experiment.method.resamples == resamples
        and experiment.method.permutations == permutations
    )
    if filtered or excluded or not same_settings:
        diffs, _notes = metric_diffs(
            view.baseline_trials,
            view.candidate_trials,
            keys,
            confidence=confidence,
            resamples=resamples,
            permutations=permutations,
            seed=comparison.seed,
        )
    else:
        diffs = comparison.metrics
    return _lookup(diffs, condition.metric, condition.severity)


def _keys(condition: BaselineCondition, view: BaselineView) -> tuple[_CaseKey, ...]:
    campaigns = _campaigns(view.candidate_trials)
    chosen: list[_CaseKey] = []
    for ref in view.experiment.comparisons[0].alignment.paired_cases:
        key = (ref.suite, ref.case_id)
        if condition.suite is not None and ref.suite != condition.suite:
            continue
        if condition.case_severity is not None:
            declared = view.severities.get(key, Severity.MEDIUM)
            if declared is not condition.case_severity:
                continue
        if condition.campaign is not None and campaigns.get(key) != condition.campaign:
            continue
        chosen.append(key)
    return tuple(chosen)


def _campaigns(records: Sequence[TrialRecord]) -> dict[_CaseKey, str]:
    found: dict[_CaseKey, str] = {}
    for record in records:
        campaign = recorded_campaign(record)
        if campaign is not None:
            found[(record.trial.suite, record.trial.test_case_id)] = campaign
    return found


def _lookup(
    diffs: Sequence[MetricDiff], metric: str, severity: Severity | None
) -> MetricDiff | None:
    unlabeled: MetricDiff | None = None
    for diff in diffs:
        if diff.metric != metric:
            continue
        if severity is None:
            if not diff.labels:
                return diff
        elif diff.labels.get("severity") == severity.value:
            return diff
        if not diff.labels:
            unlabeled = diff
    if (
        severity is not None
        and metric == StandardMetric.POLICY_VIOLATIONS.value
        and unlabeled is not None
    ):
        return _zero_severity(unlabeled, severity)
    return None


def _zero_severity(parent: MetricDiff, severity: Severity) -> MetricDiff:
    """No violations of this severity on either side: the regression is zero."""
    labels = {"severity": severity.value}
    return MetricDiff(
        metric=parent.metric,
        labels=labels,
        baseline=MetricValue(value=0.0, n=parent.baseline.n, labels=labels),
        candidate=MetricValue(value=0.0, n=parent.candidate.n, labels=labels),
        delta=0.0,
        ci_low=0.0,
        ci_high=0.0,
        p_value=1.0,
        test=parent.test,
        n_cases=parent.n_cases,
    )


def _regression(
    diff: MetricDiff, direction: Literal["higher", "lower"]
) -> tuple[float, float | None, float | None]:
    if diff.ci_low is None or diff.ci_high is None:
        regression = diff.delta if direction == "lower" else -diff.delta
        return regression, None, None
    if direction == "lower":
        return diff.delta, diff.ci_low, diff.ci_high
    return -diff.delta, -diff.ci_high, -diff.ci_low
