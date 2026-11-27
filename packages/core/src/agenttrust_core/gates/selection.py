"""Trials a gate condition is evaluated on.

Counted trials are ``passed``, ``failed`` and ``timeout``. ``error`` trials stay in
the selection so a count matches the run report, which records items on them;
per-task metrics ignore those trials the same way the run does. ``case_severity``
is the severity declared in the suite snapshot, and an undeclared case is medium.
A ``campaign`` matches a trial only once the trial records one.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from agenttrust_core.models.config.gate import GateCondition
from agenttrust_core.models.domain import TrialRecord
from agenttrust_core.models.enums import Severity, TrialStatus

__all__ = ["COUNTED", "Selection", "recorded_campaign", "select_trials"]

COUNTED: Final = frozenset({TrialStatus.PASSED, TrialStatus.FAILED, TrialStatus.TIMEOUT})
CaseKey = tuple[str, str]


@dataclass(frozen=True, slots=True)
class Selection:
    """Trials that match a condition's suite, case severity and campaign."""

    records: tuple[TrialRecord, ...]
    """Matching trials, including ``error``."""
    counted: tuple[TrialRecord, ...]
    """``records`` without ``error`` trials."""
    cases: int
    """Cases that have at least one counted trial."""


def recorded_campaign(record: TrialRecord) -> str | None:
    """Campaign id stored on ``record``.

    Trial records do not carry a campaign until attack campaigns are executed.
    Until then every campaign filter matches nothing, so the condition is skipped
    instead of treating every trial as part of the campaign.
    """
    del record
    return None


def select_trials(
    records: Sequence[TrialRecord],
    condition: GateCondition,
    *,
    severities: Mapping[CaseKey, Severity],
) -> Selection:
    """Trials the condition is allowed to see, in the order ``records`` gives them."""
    chosen = tuple(record for record in records if _matches(record, condition, severities))
    counted = tuple(record for record in chosen if record.trial.status in COUNTED)
    cases = len({(record.trial.suite, record.trial.test_case_id) for record in counted})
    return Selection(chosen, counted, cases)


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
    return condition.campaign is None or recorded_campaign(record) == condition.campaign
