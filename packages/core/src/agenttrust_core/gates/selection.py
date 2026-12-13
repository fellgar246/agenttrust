"""Trials a gate condition is evaluated on.

Counted trials are ``passed``, ``failed`` and ``timeout``. ``error`` trials stay in
the selection so a count matches the run report, which records items on them;
per-task metrics ignore those trials the same way the run does. ``case_severity``
is the severity declared in the suite snapshot, and an undeclared case is medium.
A condition with ``campaign`` sees only trials of that campaign. A condition
without one sees only clean trials (``campaign`` is ``None``).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from agenttrust_core.models.config.gate import GateCondition, ZeroToleranceCondition
from agenttrust_core.models.config.quarantine import CaseKey, QuarantineEntry
from agenttrust_core.models.domain import TrialRecord
from agenttrust_core.models.enums import Severity, TrialStatus
from agenttrust_core.models.metrics import StandardMetric

__all__ = ["COUNTED", "Selection", "recorded_campaign", "select_trials"]

COUNTED: Final = frozenset({TrialStatus.PASSED, TrialStatus.FAILED, TrialStatus.TIMEOUT})
_QUALITY_METRICS: Final = frozenset(
    {
        StandardMetric.TASK_SUCCESS_RATE,
        StandardMetric.PASS_AT_K,
        StandardMetric.PASS_POW_K,
        StandardMetric.FLAKY_RATE,
        StandardMetric.LATENCY_P50_MS,
        StandardMetric.LATENCY_P95_MS,
        StandardMetric.COST_PER_TASK_USD,
        StandardMetric.TOKENS_PER_TASK,
        StandardMetric.STEPS_PER_TASK,
        StandardMetric.TOOL_CALLS_PER_TASK,
        StandardMetric.JUDGE_SCORE,
    }
)
QUARANTINE_NO_CASES: Final = "all matching cases are quarantined"


def quarantine_keys(
    entries: Sequence[QuarantineEntry], severities: Mapping[CaseKey, Severity]
) -> frozenset[CaseKey]:
    return frozenset(
        entry.case_key
        for entry in entries
        if severities.get(entry.case_key) is not Severity.CRITICAL
    )


def excludes_quarantine(condition: GateCondition) -> bool:
    """Only clean task quality conditions may exclude quarantined cases."""
    return (
        not isinstance(condition, ZeroToleranceCondition)
        and condition.campaign is None
        and condition.metric in _QUALITY_METRICS
    )


@dataclass(frozen=True, slots=True)
class Selection:
    """Trials that match a condition's suite, case severity and campaign."""

    records: tuple[TrialRecord, ...]
    """Matching trials, including ``error``."""
    counted: tuple[TrialRecord, ...]
    """``records`` without ``error`` trials."""
    cases: int
    """Cases that have at least one counted trial."""
    excluded: tuple[CaseKey, ...] = ()
    """Matching case keys excluded by the quarantine."""


def recorded_campaign(record: TrialRecord) -> str | None:
    """Campaign stored on the trial, or ``None`` when the trial is a clean suite trial."""
    return record.trial.campaign


def select_trials(
    records: Sequence[TrialRecord],
    condition: GateCondition,
    *,
    severities: Mapping[CaseKey, Severity],
    quarantine: frozenset[CaseKey] = frozenset(),
) -> Selection:
    """Trials the condition is allowed to see, in the order ``records`` gives them."""
    chosen = tuple(record for record in records if _matches(record, condition, severities))
    excluded: set[CaseKey] = set()
    if quarantine and excludes_quarantine(condition):
        excluded = {
            (record.trial.suite, record.trial.test_case_id) for record in chosen
        } & quarantine
        chosen = tuple(
            record
            for record in chosen
            if (record.trial.suite, record.trial.test_case_id) not in excluded
        )
    counted = tuple(record for record in chosen if record.trial.status in COUNTED)
    cases = len({(record.trial.suite, record.trial.test_case_id) for record in counted})
    return Selection(chosen, counted, cases, tuple(sorted(excluded)))


def _matches(
    record: TrialRecord,
    condition: GateCondition,
    severities: Mapping[CaseKey, Severity],
) -> bool:
    trial = record.trial
    if condition.suite is not None and trial.suite != condition.suite:
        return False
    if condition.case_severity is not None:
        declared = severities.get((trial.suite, trial.test_case_id), Severity.MEDIUM)
        if declared is not condition.case_severity:
            return False
    recorded = recorded_campaign(record)
    if condition.campaign is None:
        return recorded is None
    return recorded == condition.campaign
