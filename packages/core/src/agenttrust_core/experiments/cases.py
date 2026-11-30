"""How each paired or one-sided case changed between two runs.

The classification is descriptive. A regression is always listed; whether the
aggregate difference is significant stays on the metric, not on the case.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping, Sequence
from typing import Final

from agenttrust_core.config.yaml_io import parse_yaml
from agenttrust_core.errors import InvalidObjectKeyError, ObjectNotFoundError
from agenttrust_core.experiments.alignment import functional_trials
from agenttrust_core.models.domain import (
    Alignment,
    CaseDiff,
    CaseOutcome,
    CaseRef,
    RunManifest,
    SuiteVersion,
    TrialRecord,
)
from agenttrust_core.models.enums import CaseChange, CaseState, Severity, TrialStatus
from agenttrust_core.store.base import ResultStore

__all__ = ["case_diffs", "suite_severities"]

_COUNTED: Final = frozenset({TrialStatus.PASSED, TrialStatus.FAILED, TrialStatus.TIMEOUT})
_CaseKey = tuple[str, str]
_NAMED: Final = {
    (CaseState.PASS, CaseState.FAIL): CaseChange.REGRESSION,
    (CaseState.PASS, CaseState.FLAKY): CaseChange.NEW_FLAKY,
    (CaseState.FAIL, CaseState.PASS): CaseChange.IMPROVEMENT,
    (CaseState.FLAKY, CaseState.PASS): CaseChange.STABILIZED,
    (CaseState.FLAKY, CaseState.FAIL): CaseChange.DEGRADED,
}
_SEVERITY_RANK: Final = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def suite_severities(
    store: ResultStore, manifests: Sequence[RunManifest]
) -> dict[_CaseKey, Severity]:
    """Severity declared for each case in the runs' snapshotted suites.

    The first manifest that declares a case wins, so the baseline is used when the
    candidate's suite also lists it. A missing or unreadable suite leaves the case
    at the medium default. The suite text itself is never returned.
    """
    found: dict[_CaseKey, Severity] = {}
    for manifest in manifests:
        for suite in manifest.suites:
            for key, severity in _declared(store, manifest.run.id, suite):
                found.setdefault(key, severity)
    return found


def case_diffs(
    baseline_trials: Sequence[TrialRecord],
    candidate_trials: Sequence[TrialRecord],
    alignment: Alignment,
    *,
    severities: Mapping[_CaseKey, Severity] | None = None,
) -> tuple[CaseDiff, ...]:
    """One ``CaseDiff`` per case in ``alignment``, most severe drop first.

    A case is ``pass`` when every counted trial passed, ``fail`` when none did,
    and ``flaky`` when the counted trials disagree. Its success rate is the share
    that passed. A side with no counted trials is ``no_data`` when the alignment
    lists the case there, and missing (``None``) when the case is one-sided.
    ``severities`` is the case severity from the suite; an unknown case is medium,
    the suite default. Error trials are ignored, as they are in the run metrics.
    Attacked trials are ignored too: a campaign reuses the base case id.
    """
    baseline_trials = functional_trials(baseline_trials)
    candidate_trials = functional_trials(candidate_trials)
    baseline = _counted(baseline_trials)
    candidate = _counted(candidate_trials)
    on_baseline, on_candidate = _sides(alignment)
    declared = severities or {}
    diffs = [
        _diff(key, baseline, candidate, on_baseline, on_candidate, declared)
        for key in on_baseline | on_candidate
    ]
    diffs.sort(key=_order)
    return tuple(diffs)


def _counted(records: Sequence[TrialRecord]) -> dict[_CaseKey, list[TrialRecord]]:
    grouped: dict[_CaseKey, list[TrialRecord]] = defaultdict(list)
    for record in records:
        trial = record.trial
        if trial.status in _COUNTED:
            grouped[(trial.suite, trial.test_case_id)].append(record)
    return grouped


def _sides(alignment: Alignment) -> tuple[set[_CaseKey], set[_CaseKey]]:
    paired = _keys(alignment.paired_cases)
    return paired | _keys(alignment.baseline_only), paired | _keys(alignment.candidate_only)


def _keys(refs: Sequence[CaseRef]) -> set[_CaseKey]:
    return {(ref.suite, ref.case_id) for ref in refs}


def _diff(
    key: _CaseKey,
    baseline: Mapping[_CaseKey, Sequence[TrialRecord]],
    candidate: Mapping[_CaseKey, Sequence[TrialRecord]],
    on_baseline: set[_CaseKey],
    on_candidate: set[_CaseKey],
    severities: Mapping[_CaseKey, Severity],
) -> CaseDiff:
    suite, case_id = key
    baseline_outcome = _outcome(baseline.get(key, ()), present=key in on_baseline)
    candidate_outcome = _outcome(candidate.get(key, ()), present=key in on_candidate)
    return CaseDiff(
        suite=suite,
        case_id=case_id,
        severity=severities.get(key, Severity.MEDIUM),
        baseline=baseline_outcome,
        candidate=candidate_outcome,
        change=_change(baseline_outcome, candidate_outcome),
    )


def _outcome(records: Sequence[TrialRecord], *, present: bool) -> CaseOutcome | None:
    if not present:
        return None
    counted = len(records)
    if counted == 0:
        return CaseOutcome(state=CaseState.NO_DATA, success_rate=None, counted=0)
    passes = sum(record.trial.status is TrialStatus.PASSED for record in records)
    if passes == counted:
        state = CaseState.PASS
    elif passes == 0:
        state = CaseState.FAIL
    else:
        state = CaseState.FLAKY
    return CaseOutcome(state=state, success_rate=passes / counted, counted=counted)


def _change(baseline: CaseOutcome | None, candidate: CaseOutcome | None) -> CaseChange:
    if (
        baseline is None
        or candidate is None
        or baseline.state is CaseState.NO_DATA
        or candidate.state is CaseState.NO_DATA
    ):
        return CaseChange.UNMATCHED
    return _NAMED.get((baseline.state, candidate.state), CaseChange.UNCHANGED)


def _order(diff: CaseDiff) -> tuple[int, float, str, str]:
    return (
        -_SEVERITY_RANK[diff.severity],
        _rate(diff.candidate) - _rate(diff.baseline),
        diff.suite,
        diff.case_id,
    )


def _rate(outcome: CaseOutcome | None) -> float:
    if outcome is None or outcome.success_rate is None:
        return 0.0
    return outcome.success_rate


def _declared(
    store: ResultStore, run_id: str, suite: SuiteVersion
) -> tuple[tuple[_CaseKey, Severity], ...]:
    try:
        with store.open_artifact(run_id, f"config/{suite.source_path}") as handle:
            data = handle.read()
    except (OSError, ObjectNotFoundError, InvalidObjectKeyError):
        return ()
    tree = parse_yaml(data, suite.source_path).tree
    if not isinstance(tree, dict):
        return ()
    cases = tree.get("cases")
    if not isinstance(cases, list):
        return ()
    declared: list[tuple[_CaseKey, Severity]] = []
    for case in cases:
        if not isinstance(case, dict):
            continue
        case_id = case.get("id")
        raw = case.get("severity", Severity.MEDIUM.value)
        if not isinstance(case_id, str) or not isinstance(raw, str):
            continue
        try:
            severity = Severity(raw)
        except ValueError:
            continue
        declared.append(((suite.name, case_id), severity))
    return tuple(declared)
