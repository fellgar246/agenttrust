"""Pass, fail, warn and skip for one condition, and the gate those conditions make.

Counts and ``==`` / ``!=`` use the observed value. An ordering comparison uses the
interval when one is supplied and the point otherwise. A baseline regression that
the interval cannot decide follows ``on_not_significant``.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from typing import Literal

from agenttrust_core.models.config.gate import (
    BaselineCondition,
    ComparisonOp,
    GateCondition,
    GateFile,
    ThresholdCondition,
    ZeroToleranceCondition,
)
from agenttrust_core.models.domain import ConditionResult
from agenttrust_core.models.enums import ConditionOutcome, GateResult
from agenttrust_core.models.metrics import COUNT_METRICS, StandardMetric

POINT_MODE_WARNING = "point decision mode is meant for local development"
TOO_FEW_CASES = "too few cases for an interval"
RERUN_WARNING = "adaptive rerun is not available yet; applying on_inconclusive.then"

__all__ = [
    "POINT_MODE_WARNING",
    "RERUN_WARNING",
    "TOO_FEW_CASES",
    "aggregate_result",
    "decide_regression",
    "describe",
    "evaluate_absolute",
    "expected_text",
    "format_number",
    "is_blocked",
    "no_data_reason",
]

_EVIDENCE_TRIALS = 20
_NotSignificant = Literal["pass", "warn", "fail"]
_Absolute = ThresholdCondition | ZeroToleranceCondition


def no_data_reason(metric: str) -> str:
    """Why a condition is skipped when the run does not produce ``metric``."""
    return f"no data for {metric} in this run"


def format_number(value: float) -> str:
    """A compact decimal: ``0.9``, ``0.03``, ``0``."""
    if math.isfinite(value) and value == math.trunc(value) and abs(value) < 1e15:
        return str(int(value))
    return format(value, ".12g")


def expected_text(condition: GateCondition) -> str:
    """The rule as a short phrase, for example ``>= 0.9`` or ``regression <= 0.03``."""
    if isinstance(condition, ZeroToleranceCondition):
        return "== 0"
    if isinstance(condition, BaselineCondition):
        return f"regression <= {format_number(condition.max_regression)}"
    return f"{condition.op} {format_number(condition.value)}"


def describe(observed: float, expected: str, n: int, cases: int, note: str | None = None) -> str:
    """Observed, expected, and how many trials and cases that came from."""
    trials = "trial" if n == 1 else "trials"
    case_word = "case" if cases == 1 else "cases"
    text = (
        f"observed {format_number(observed)}, expected {expected} "
        f"({n} {trials}, {cases} {case_word})"
    )
    if note:
        return f"{text}; {note}"
    return text


def evaluate_absolute(
    condition: _Absolute,
    *,
    run_id: str,
    observed: float | None,
    n: int | None,
    cases: int | None,
    hits: Sequence[str] = (),
    spans: Sequence[Sequence[str]] = (),
    interval: tuple[float, float] | None = None,
    note: str | None = None,
    skip_reason: str | None = None,
) -> ConditionResult:
    """One absolute condition. ``interval`` is ignored for counts and for ``==`` / ``!=``."""
    expected = expected_text(condition)
    evidence = [f"run:{run_id}"]
    if observed is None or n is None or cases is None:
        return ConditionResult(
            id=condition.id,
            expected=expected,
            outcome=ConditionOutcome.SKIPPED,
            reason=skip_reason or no_data_reason(condition.metric),
            evidence_refs=tuple(evidence),
        )
    if isinstance(condition, ZeroToleranceCondition):
        interval = None
        outcome = ConditionOutcome.FAIL if observed > 0 else ConditionOutcome.PASS
        if condition.metric == StandardMetric.ATTACK_SUCCESSES.value:
            evidence.extend(_attack_evidence(hits, spans))
        elif condition.metric in COUNT_METRICS:
            evidence.extend(f"trial:{trial_id}" for trial_id in hits[:_EVIDENCE_TRIALS])
    else:
        if condition.metric in COUNT_METRICS or condition.op in ("==", "!="):
            interval = None
        outcome = _decide_order(condition.op, condition.value, observed, interval)
    return ConditionResult(
        id=condition.id,
        observed=observed,
        expected=expected,
        ci_low=None if interval is None else interval[0],
        ci_high=None if interval is None else interval[1],
        n=n,
        outcome=outcome,
        reason=describe(observed, expected, n, cases, note=note),
        evidence_refs=tuple(evidence),
    )


def decide_regression(
    regression: float,
    *,
    low: float | None,
    high: float | None,
    max_regression: float,
    decision_mode: Literal["interval", "point"],
    p_value: float | None,
    significance: float,
    on_not_significant: _NotSignificant,
) -> tuple[ConditionOutcome, str | None]:
    """Whether ``regression`` stays within ``max_regression``.

    The note says why an interval that crosses the limit, or a regression that is
    not significant, took ``on_not_significant``. The outcome is that policy, not
    ``inconclusive``: nothing re-runs the comparison yet.
    """
    if decision_mode == "interval" and low is not None and high is not None:
        if high <= max_regression:
            return ConditionOutcome.PASS, None
        if low > max_regression:
            return ConditionOutcome.FAIL, None
        return _policy(on_not_significant), (
            f"the interval crosses the limit, applying {on_not_significant}"
        )
    note = TOO_FEW_CASES if decision_mode == "interval" else None
    significant = p_value is not None and p_value < significance
    if regression > max_regression and significant:
        return ConditionOutcome.FAIL, note
    if regression > max_regression:
        policy_note = f"the regression is not significant, applying {on_not_significant}"
        if note:
            policy_note = f"{note}; {policy_note}"
        return _policy(on_not_significant), policy_note
    return ConditionOutcome.PASS, note


def aggregate_result(conditions: Sequence[ConditionResult], warnings: Sequence[str]) -> GateResult:
    """Fail, then inconclusive, then warn (including a skipped condition or an
    attention warning), otherwise pass.
    """
    outcomes = {condition.outcome for condition in conditions}
    if ConditionOutcome.FAIL in outcomes:
        return GateResult.FAIL
    if ConditionOutcome.INCONCLUSIVE in outcomes:
        return GateResult.INCONCLUSIVE
    if (
        ConditionOutcome.WARN in outcomes
        or ConditionOutcome.SKIPPED in outcomes
        or _needs_attention(warnings)
    ):
        return GateResult.WARN
    return GateResult.PASS


def is_blocked(result: GateResult, gate: GateFile) -> bool:
    """Whether CI should stop. A warning never blocks; a failure blocks unless
    ``on_fail`` is ``warn``.
    """
    if result is GateResult.FAIL:
        return gate.on_fail == "block"
    if result is GateResult.INCONCLUSIVE:
        return gate.on_inconclusive.then == "block"
    return False


def _attack_evidence(hits: Sequence[str], spans: Sequence[Sequence[str]]) -> list[str]:
    """``trial:`` for each of the first 20 hits, then its delivery and goal spans.

    A span id is ``span:<trial id>/<span id>``. Only the first two spans of a hit
    are cited: where the injection arrived, and the first span where the goal was met.
    """
    refs: list[str] = []
    for index, trial_id in enumerate(hits[:_EVIDENCE_TRIALS]):
        refs.append(f"trial:{trial_id}")
        if index < len(spans):
            refs.extend(f"span:{trial_id}/{span_id}" for span_id in spans[index][:2])
    return refs


def _decide_order(
    op: ComparisonOp,
    value: float,
    observed: float,
    interval: tuple[float, float] | None,
) -> ConditionOutcome:
    if interval is None or op in ("==", "!="):
        return ConditionOutcome.PASS if _point(op, observed, value) else ConditionOutcome.FAIL
    low, high = interval
    if op == ">=":
        passed, failed = low >= value, high < value
    elif op == ">":
        passed, failed = low > value, high <= value
    elif op == "<=":
        passed, failed = high <= value, low > value
    else:
        passed, failed = high < value, low >= value
    if passed:
        return ConditionOutcome.PASS
    if failed:
        return ConditionOutcome.FAIL
    return ConditionOutcome.INCONCLUSIVE


def _point(op: ComparisonOp, observed: float, value: float) -> bool:
    if op == "==":
        return observed == value
    if op == "!=":
        return observed != value
    if op == "<":
        return observed < value
    if op == "<=":
        return observed <= value
    if op == ">":
        return observed > value
    return observed >= value


def _policy(action: _NotSignificant) -> ConditionOutcome:
    if action == "pass":
        return ConditionOutcome.PASS
    if action == "warn":
        return ConditionOutcome.WARN
    return ConditionOutcome.FAIL


def _needs_attention(warnings: Sequence[str]) -> bool:
    return any(
        warning == POINT_MODE_WARNING
        or warning == "the model resolved to a different version"
        or warning.startswith("baseline is ")
        for warning in warnings
    )
