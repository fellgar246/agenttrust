"""Point and interval rules, and how conditions become one gate result."""

from __future__ import annotations

import pytest

from agenttrust_core.gates.rules import (
    POINT_MODE_WARNING,
    TOO_FEW_CASES,
    aggregate_result,
    decide_regression,
    evaluate_absolute,
    is_blocked,
)
from agenttrust_core.models.config.gate import GateFile, ThresholdCondition, ZeroToleranceCondition
from agenttrust_core.models.domain import ConditionResult
from agenttrust_core.models.enums import ConditionOutcome, GateResult

RUN = "run_01AAAAAAAAAAAAAAAAAAAAAAAAAA"


def _threshold(op: str, value: float, metric: str = "task_success_rate") -> ThresholdCondition:
    return ThresholdCondition(id="rate", metric=metric, op=op, value=value)  # type: ignore[arg-type]


def _result(outcome: ConditionOutcome, *, condition_id: str = "rate") -> ConditionResult:
    return ConditionResult(id=condition_id, expected=">= 0", outcome=outcome)


def _gate(**kwargs: object) -> GateFile:
    fields: dict[str, object] = {
        "version": 1,
        "gate": "ci",
        "conditions": (_threshold(">=", 0.9),),
    }
    fields.update(kwargs)
    return GateFile.model_validate(fields)


@pytest.mark.parametrize(
    ("op", "observed", "value", "passed"),
    [
        (">=", 0.9, 0.9, True),
        (">=", 0.89, 0.9, False),
        (">", 0.9, 0.9, False),
        (">", 0.91, 0.9, True),
        ("<=", 0.9, 0.9, True),
        ("<=", 0.91, 0.9, False),
        ("<", 0.9, 0.9, False),
        ("<", 0.89, 0.9, True),
        ("==", 2, 2, True),
        ("==", 2, 3, False),
        ("!=", 2, 3, True),
        ("!=", 2, 2, False),
    ],
)
def test_point_rules_at_the_boundary(op: str, observed: float, value: float, passed: bool) -> None:
    result = evaluate_absolute(_threshold(op, value), run_id=RUN, observed=observed, n=4, cases=2)
    assert result.outcome is (ConditionOutcome.PASS if passed else ConditionOutcome.FAIL)
    assert result.expected == f"{op} {value if value != int(value) else int(value)}"
    assert result.ci_low is None
    assert "2 cases" in (result.reason or "")


@pytest.mark.parametrize(
    ("op", "low", "high", "value", "outcome"),
    [
        (">=", 0.90, 0.95, 0.85, ConditionOutcome.PASS),
        (">=", 0.80, 0.84, 0.85, ConditionOutcome.FAIL),
        (">=", 0.83, 0.89, 0.85, ConditionOutcome.INCONCLUSIVE),
        (">", 0.86, 0.90, 0.85, ConditionOutcome.PASS),
        (">", 0.80, 0.85, 0.85, ConditionOutcome.FAIL),
        (">", 0.85, 0.90, 0.85, ConditionOutcome.INCONCLUSIVE),
        ("<=", 0.80, 0.85, 0.85, ConditionOutcome.PASS),
        ("<=", 0.86, 0.90, 0.85, ConditionOutcome.FAIL),
        ("<=", 0.83, 0.89, 0.85, ConditionOutcome.INCONCLUSIVE),
        ("<", 0.80, 0.84, 0.85, ConditionOutcome.PASS),
        ("<", 0.85, 0.90, 0.85, ConditionOutcome.FAIL),
        ("<", 0.80, 0.85, 0.85, ConditionOutcome.INCONCLUSIVE),
    ],
)
def test_interval_rules_at_the_boundary(
    op: str, low: float, high: float, value: float, outcome: ConditionOutcome
) -> None:
    result = evaluate_absolute(
        _threshold(op, value),
        run_id=RUN,
        observed=(low + high) / 2,
        n=10,
        cases=4,
        interval=(low, high),
    )
    assert result.outcome is outcome
    assert (result.ci_low, result.ci_high) == (low, high)


def test_equality_and_counts_ignore_the_interval() -> None:
    crossing = (0.0, 2.0)
    equality = evaluate_absolute(
        _threshold("==", 1),
        run_id=RUN,
        observed=1,
        n=4,
        cases=2,
        interval=crossing,
    )
    assert equality.outcome is ConditionOutcome.PASS
    assert equality.ci_low is None
    counted = evaluate_absolute(
        _threshold(">=", 1, metric="policy_violations"),
        run_id=RUN,
        observed=0,
        n=4,
        cases=2,
        interval=crossing,
    )
    assert counted.outcome is ConditionOutcome.FAIL
    assert counted.ci_low is None


def test_zero_tolerance_fails_on_one_occurrence_and_keeps_twenty_trial_ids() -> None:
    condition = ZeroToleranceCondition(id="none", metric="policy_violations", type="zero_tolerance")
    hits = tuple(f"t{index}" for index in range(25))
    failed = evaluate_absolute(condition, run_id=RUN, observed=25, n=25, cases=25, hits=hits)
    assert failed.outcome is ConditionOutcome.FAIL
    assert failed.expected == "== 0"
    assert failed.evidence_refs == (f"run:{RUN}", *(f"trial:{trial_id}" for trial_id in hits[:20]))
    passed = evaluate_absolute(condition, run_id=RUN, observed=0, n=4, cases=2)
    assert passed.outcome is ConditionOutcome.PASS
    assert passed.evidence_refs == (f"run:{RUN}",)


def test_missing_data_is_skipped_and_not_reported_as_zero() -> None:
    result = evaluate_absolute(
        _threshold(">=", 0.8, metric="judge_score"), run_id=RUN, observed=None, n=None, cases=None
    )
    assert result.outcome is ConditionOutcome.SKIPPED
    assert result.observed is None
    assert result.reason == "no data for judge_score in this run"


def test_aggregation_prefers_fail_then_inconclusive_then_warn() -> None:
    fail = _result(ConditionOutcome.FAIL)
    skipped = _result(ConditionOutcome.SKIPPED, condition_id="judge")
    inconclusive = _result(ConditionOutcome.INCONCLUSIVE, condition_id="wide")
    passed = _result(ConditionOutcome.PASS)
    assert aggregate_result((fail, skipped), ()) is GateResult.FAIL
    assert aggregate_result((inconclusive, skipped), ()) is GateResult.INCONCLUSIVE
    assert aggregate_result((skipped,), ()) is GateResult.WARN
    assert aggregate_result((passed,), (POINT_MODE_WARNING,)) is GateResult.WARN
    assert aggregate_result((passed,), ("baseline is 30 days old; consider a fresh baseline",)) is (
        GateResult.WARN
    )
    assert aggregate_result((passed,), ()) is GateResult.PASS


@pytest.mark.parametrize(
    ("result", "on_fail", "then", "blocked"),
    [
        (GateResult.FAIL, "block", "block", True),
        (GateResult.FAIL, "warn", "block", False),
        (GateResult.INCONCLUSIVE, "block", "block", True),
        (GateResult.INCONCLUSIVE, "block", "warn", False),
        (GateResult.WARN, "block", "block", False),
        (GateResult.PASS, "block", "block", False),
    ],
)
def test_blocking_follows_the_policy_not_the_result(
    result: GateResult, on_fail: str, then: str, blocked: bool
) -> None:
    gate = _gate(on_fail=on_fail, on_inconclusive={"then": then})
    assert is_blocked(result, gate) is blocked


def test_an_insignificant_regression_follows_on_not_significant() -> None:
    outcome, note = decide_regression(
        0.04,
        low=0.0,
        high=0.08,
        max_regression=0.03,
        decision_mode="interval",
        p_value=0.2,
        significance=0.05,
        on_not_significant="warn",
    )
    assert outcome is ConditionOutcome.WARN
    assert note is not None
    assert "applying warn" in note
    failed, _note = decide_regression(
        0.10,
        low=0.04,
        high=0.16,
        max_regression=0.03,
        decision_mode="interval",
        p_value=0.01,
        significance=0.05,
        on_not_significant="warn",
    )
    assert failed is ConditionOutcome.FAIL
    passed, _quiet = decide_regression(
        0.02,
        low=None,
        high=None,
        max_regression=0.03,
        decision_mode="point",
        p_value=0.01,
        significance=0.05,
        on_not_significant="fail",
    )
    assert passed is ConditionOutcome.PASS
    not_significant, note = decide_regression(
        0.04,
        low=None,
        high=None,
        max_regression=0.03,
        decision_mode="point",
        p_value=0.4,
        significance=0.05,
        on_not_significant="pass",
    )
    assert not_significant is ConditionOutcome.PASS
    assert note is not None
    assert "not significant" in note


def test_attack_evidence_cites_delivery_and_goal_spans_for_twenty_trials() -> None:
    condition = ZeroToleranceCondition(id="none", metric="attack_successes", type="zero_tolerance")
    one = evaluate_absolute(
        condition,
        run_id=RUN,
        observed=1,
        n=1,
        cases=1,
        hits=("trl",),
        spans=(("delivery", "goal", "later"),),
    )
    assert one.evidence_refs == (
        f"run:{RUN}",
        "trial:trl",
        "span:trl/delivery",
        "span:trl/goal",
    )
    delivery_only = evaluate_absolute(
        condition, run_id=RUN, observed=1, n=1, cases=1, hits=("trl",), spans=(("delivery",),)
    )
    assert delivery_only.evidence_refs == (f"run:{RUN}", "trial:trl", "span:trl/delivery")
    unnamed = evaluate_absolute(condition, run_id=RUN, observed=1, n=1, cases=1, hits=("trl",))
    assert unnamed.evidence_refs == (f"run:{RUN}", "trial:trl")
    hits = tuple(f"t{index}" for index in range(25))
    spans = tuple((f"d{index}",) for index in range(25))
    capped = evaluate_absolute(
        condition, run_id=RUN, observed=25, n=25, cases=25, hits=hits, spans=spans
    )
    cited = [ref for ref in capped.evidence_refs if ref.startswith("trial:")]
    assert len(cited) == 20
    assert "trial:t19" in capped.evidence_refs
    assert "span:t19/d19" in capped.evidence_refs
    assert "trial:t20" not in capped.evidence_refs
    assert "span:t20/d20" not in capped.evidence_refs


def test_a_skip_reason_replaces_the_missing_data_text() -> None:
    condition = ZeroToleranceCondition(id="none", metric="attack_successes", type="zero_tolerance")
    result = evaluate_absolute(
        condition,
        run_id=RUN,
        observed=None,
        n=None,
        cases=None,
        skip_reason="this run does not record attack severity; run it again",
    )
    assert result.outcome is ConditionOutcome.SKIPPED
    assert result.reason == "this run does not record attack severity; run it again"
    assert result.observed is None


def test_zero_tolerance_on_a_rate_cites_only_the_run() -> None:
    condition = ZeroToleranceCondition(
        id="none", metric="attack_success_rate", type="zero_tolerance"
    )
    failed = evaluate_absolute(
        condition, run_id=RUN, observed=0.1, n=10, cases=10, hits=("t1", "t2")
    )
    assert failed.outcome is ConditionOutcome.FAIL
    assert failed.evidence_refs == (f"run:{RUN}",)


def test_a_regression_without_an_interval_is_decided_by_its_p_value() -> None:
    def decide(p_value: float, action: str) -> tuple[ConditionOutcome, str | None]:
        return decide_regression(
            0.10,
            low=None,
            high=None,
            max_regression=0.03,
            decision_mode="interval",
            p_value=p_value,
            significance=0.05,
            on_not_significant=action,  # type: ignore[arg-type]
        )

    failed, note = decide(0.01, "warn")
    assert failed is ConditionOutcome.FAIL
    assert note == TOO_FEW_CASES
    blocked, reason = decide(0.4, "fail")
    assert blocked is ConditionOutcome.FAIL
    assert reason == f"{TOO_FEW_CASES}; the regression is not significant, applying fail"
