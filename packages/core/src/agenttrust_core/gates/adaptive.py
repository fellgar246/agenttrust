"""Which inconclusive conditions a rerun can decide, and the next round of attempts.

A round is one new trial on every case of a condition that is still undecided.
The first extra round, when some cases have fewer counted trials than others,
only fills those short cases. Looking at a round where the cases have different
lengths would not be a Robbins interval. Trials that do not fit in
``max_extra_trials`` are left unused, so a round is never partial.

The interval of the original run stays the one the gate already computed. This
module is what a rerun uses after that interval comes back inconclusive.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from decimal import Decimal
from typing import TypeGuard

from pydantic import NonNegativeInt, ValidationError

from agenttrust_core.errors import ObjectNotFoundError
from agenttrust_core.gates.rules import describe
from agenttrust_core.models.base import ATModel, Money
from agenttrust_core.models.config.gate import (
    BaselineCondition,
    GateCondition,
    GateFile,
    ThresholdCondition,
    ZeroToleranceCondition,
)
from agenttrust_core.models.domain import ConditionResult
from agenttrust_core.models.domain.gate import RerunStop
from agenttrust_core.models.enums import ConditionOutcome, RunTrigger
from agenttrust_core.models.ids import RunId
from agenttrust_core.models.metrics import COUNT_METRICS, METRIC_CLASS, PROPORTION_METRICS
from agenttrust_core.stats.proportions import binary_rows
from agenttrust_core.stats.sequential import sequential_decision
from agenttrust_core.store.base import ResultStore

__all__ = [
    "CAMPAIGN_NOT_RERUN",
    "NOT_RERUNNABLE",
    "SKIPPED_RERUN",
    "ActiveCondition",
    "NotedCondition",
    "RerunReport",
    "RerunStop",
    "extension_ids",
    "load_rerun_note",
    "not_rerunnable_reason",
    "plan_round",
    "rerunnable",
    "sequence_result",
    "store_rerun_note",
]

SKIPPED_RERUN = "rerun skipped for this check"
NOT_RERUNNABLE = "this condition is inconclusive and was not rerun"
CAMPAIGN_NOT_RERUN = f"{NOT_RERUNNABLE}: its trials come from an attack campaign"

_ORDERING = frozenset({">=", ">", "<=", "<"})
_NOTE = "reports/rerun.json"
_Case = tuple[str, str]


@dataclass(frozen=True, slots=True)
class ActiveCondition:
    """One condition a rerun is still trying to decide."""

    gate_name: str
    condition_id: str
    op: str
    threshold: float
    confidence: float
    max_extra_trials: int
    cases: tuple[_Case, ...]
    added: int = 0
    rounds: int = 0
    stop: RerunStop | None = None

    def stopped(self, stop: RerunStop) -> ActiveCondition:
        return replace(self, stop=stop)

    def advanced(self, trials: int, *, looked: bool) -> ActiveCondition:
        return replace(self, added=self.added + trials, rounds=self.rounds + (1 if looked else 0))

    def noted(self) -> NotedCondition:
        return NotedCondition(
            gate_name=self.gate_name,
            condition_id=self.condition_id,
            stop=self.stop,
            added=self.added,
            rounds=self.rounds,
        )


class NotedCondition(ATModel):
    """How one condition left a rerun."""

    gate_name: str
    condition_id: str
    stop: RerunStop | None = None
    added: NonNegativeInt = 0
    """Trials the rerun added on this condition's cases, including ones that did not count."""
    rounds: NonNegativeInt = 0
    """Extra rounds the rerun looked at."""


class RerunReport(ATModel):
    """What one rerun added. Stored with its extension, so a later check reads it."""

    extension_run_id: RunId | None = None
    """Empty when the rerun stopped before running a trial."""
    extra_trials: NonNegativeInt = 0
    extra_cost_usd: Money = Decimal(0)
    conditions: tuple[NotedCondition, ...] = ()


def rerunnable(condition: GateCondition, gate: GateFile) -> TypeGuard[ThresholdCondition]:
    """Whether a rerun can decide ``condition`` with a Robbins interval.

    That interval is for a 0/1 trial rate compared with ``>=``, ``>``, ``<=`` or
    ``<`` in interval mode. Pass-at-k, pass^k, a flaky rate, a count, an equality
    and a baseline comparison are not.
    """
    return (
        gate.decision_mode == "interval"
        and isinstance(condition, ThresholdCondition)
        and condition.op in _ORDERING
        and condition.metric in PROPORTION_METRICS
    )


def not_rerunnable_reason(condition: GateCondition, gate: GateFile) -> str:
    """Why ``condition`` stays inconclusive when the gate asked for a rerun."""
    if gate.decision_mode == "point":
        return f"{NOT_RERUNNABLE}: point mode decides from the observed value"
    if isinstance(condition, BaselineCondition):
        return f"{NOT_RERUNNABLE}: a baseline comparison uses on_not_significant"
    if isinstance(condition, ZeroToleranceCondition) or condition.metric in COUNT_METRICS:
        return f"{NOT_RERUNNABLE}: a count is decided from the observed total"
    if condition.metric in METRIC_CLASS and METRIC_CLASS[condition.metric] == "per_case":
        return f"{NOT_RERUNNABLE}: {condition.metric} is a fraction of cases"
    if condition.op in ("==", "!="):
        return f"{NOT_RERUNNABLE}: an equality comparison uses the observed value"
    return f"{NOT_RERUNNABLE}: {condition.metric} is not a trial success rate"


def plan_round(
    conditions: Sequence[ActiveCondition],
    counted: Mapping[_Case, int],
    max_attempt: Mapping[_Case, int],
) -> tuple[dict[_Case, int], tuple[ActiveCondition, ...]]:
    """The next attempt of each case, and conditions updated with stops.

    A condition whose cases do not all have the same number of counted trials is
    padded: only its short cases are scheduled, one attempt each. No condition
    is given a partial round, and a case is not scheduled past ``max_extra_trials``.

    ``counted`` and ``max_attempt`` are keyed by suite and case id.
    """
    active = [item for item in conditions if item.stop is None]
    stopped = [item for item in conditions if item.stop is not None]
    if not active:
        return {}, tuple(conditions)
    padding = any(_uneven(item, counted) for item in active)
    wanted: dict[_Case, int] = {}
    kept: list[ActiveCondition] = []
    for item in active:
        cases = item.cases
        if padding and not _uneven(item, counted):
            kept.append(item)
            continue
        short = _short(item, counted) if padding else cases
        if item.added + len(short) > item.max_extra_trials:
            stopped.append(item.stopped("max_extra_trials"))
            continue
        for case in short:
            attempt = max_attempt.get(case, 0) + 1
            current = wanted.get(case)
            wanted[case] = attempt if current is None else max(current, attempt)
        kept.append(item)
    return wanted, (*kept, *stopped)


def sequence_result(
    result: ConditionResult,
    rows: Sequence[Sequence[float]],
    *,
    op: str,
    threshold: float,
    confidence: float,
    noted: NotedCondition,
) -> ConditionResult:
    """Replace the interval of a condition the rerun took on with its Robbins decision.

    When the cases have different lengths, after an error or a cancelled round, the
    decision uses the first trials every case has: the sequence was valid at that
    round too. The reason says the claim is the mean of these cases, not the rate
    of a new one. Without usable 0/1 trials the condition stays inconclusive.
    """
    stop = noted.stop
    extra = {"extra_trials": noted.added, "extra_rounds": noted.rounds}
    length = min((len(row) for row in rows), default=0)
    if length == 0 or not binary_rows(rows):
        return result.model_copy(
            update={
                "outcome": ConditionOutcome.INCONCLUSIVE,
                "reason": "inconclusive after the rerun: not every case has a 0/1 trial",
                "rerun_stop": stop,
                **extra,
            }
        )
    even = tuple(tuple(row[:length]) for row in rows)
    decision = sequential_decision(even, threshold=threshold, op=op, confidence=confidence)
    outcome = {
        "pass": ConditionOutcome.PASS,
        "fail": ConditionOutcome.FAIL,
        "continue": ConditionOutcome.INCONCLUSIVE,
    }[decision.outcome]
    flat = [float(value) for row in even for value in row]
    observed = sum(flat) / len(flat)
    note = "mean of these cases"
    if any(len(row) > length for row in rows):
        note = f"{note}; the first {length} trials of each case"
    if stop is not None and outcome is ConditionOutcome.INCONCLUSIVE:
        note = f"{note}; rerun stopped ({stop})"
    return result.model_copy(
        update={
            "observed": observed,
            "ci_low": decision.lower,
            "ci_high": decision.upper,
            "n": len(flat),
            "outcome": outcome,
            "reason": describe(observed, result.expected, len(flat), len(even), note=note),
            "rerun_stop": "decided" if outcome is not ConditionOutcome.INCONCLUSIVE else stop,
            **extra,
        }
    )


def store_rerun_note(store: ResultStore, report: RerunReport) -> None:
    """Store ``report`` with its extension, so a later check does not run it again."""
    if report.extension_run_id is None:
        raise ValueError("a rerun note is stored with an extension run")
    store.write_artifact(
        report.extension_run_id,
        _NOTE,
        report.model_dump_json().encode(),
        "application/json",
    )


def load_rerun_note(store: ResultStore, run_id: str) -> RerunReport | None:
    """The note stored with an extension, or ``None`` when it has none or cannot be read."""
    try:
        raw = store.open_artifact(run_id, _NOTE).read()
    except ObjectNotFoundError:
        return None
    try:
        return RerunReport.model_validate_json(raw)
    except ValidationError:
        return None


def extension_ids(store: ResultStore, run_id: str) -> tuple[str, ...]:
    """Extension runs of ``run_id``, oldest first."""
    found: list[tuple[str, str]] = []
    for summary in store.list_runs(limit=None):
        if summary.trigger is not RunTrigger.RERUN or summary.status == "corrupt":
            continue
        manifest = store.get_run(summary.run_id)
        if manifest.run.extends == run_id and manifest.run.started_at is not None:
            found.append((manifest.run.started_at.isoformat(), manifest.run.id))
    found.sort()
    return tuple(run for _started, run in found)


def _uneven(condition: ActiveCondition, counted: Mapping[_Case, int]) -> bool:
    lengths = [counted.get(case, 0) for case in condition.cases]
    return len(set(lengths)) > 1


def _short(condition: ActiveCondition, counted: Mapping[_Case, int]) -> tuple[_Case, ...]:
    lengths = [counted.get(case, 0) for case in condition.cases]
    longest = max(lengths) if lengths else 0
    return tuple(case for case in condition.cases if counted.get(case, 0) < longest)
