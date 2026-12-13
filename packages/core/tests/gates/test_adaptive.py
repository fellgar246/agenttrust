"""Round planning for an inconclusive gate. No trials are run."""

from __future__ import annotations

from agenttrust_core.gates import _with_reruns
from agenttrust_core.gates.adaptive import (
    CAMPAIGN_NOT_RERUN,
    ActiveCondition,
    NotedCondition,
    RerunReport,
    not_rerunnable_reason,
    plan_round,
    sequence_result,
)
from agenttrust_core.models.config.gate import (
    BaselineCondition,
    GateFile,
    ThresholdCondition,
    ZeroToleranceCondition,
)
from agenttrust_core.models.domain.gate import ConditionOutcome, ConditionResult


def _condition(
    *cases: str, added: int = 0, limit: int = 200, stop: str | None = None
) -> ActiveCondition:
    return ActiveCondition(
        gate_name="release",
        condition_id="success",
        op=">=",
        threshold=0.8,
        confidence=0.95,
        max_extra_trials=limit,
        cases=tuple(("functional", case) for case in cases),
        added=added,
        stop=stop,  # type: ignore[arg-type]
    )


def test_a_round_adds_one_attempt_to_every_case() -> None:
    condition = _condition("a", "b")
    counted = {("functional", "a"): 3, ("functional", "b"): 3}
    highest = {("functional", "a"): 3, ("functional", "b"): 3}
    attempts, updated = plan_round((condition,), counted, highest)
    assert attempts == {("functional", "a"): 4, ("functional", "b"): 4}
    assert updated[0].stop is None


def test_the_first_extra_round_fills_short_cases_only() -> None:
    condition = _condition("a", "b", "c")
    counted = {("functional", "a"): 3, ("functional", "b"): 3, ("functional", "c"): 1}
    highest = {("functional", "a"): 3, ("functional", "b"): 3, ("functional", "c"): 2}
    attempts, updated = plan_round((condition,), counted, highest)
    assert attempts == {("functional", "c"): 3}
    assert updated[0].stop is None


def test_a_round_that_does_not_fit_stops_at_the_cap() -> None:
    condition = _condition("a", "b", added=3, limit=4)
    counted = {("functional", "a"): 1, ("functional", "b"): 1}
    highest = {("functional", "a"): 1, ("functional", "b"): 1}
    attempts, updated = plan_round((condition,), counted, highest)
    assert attempts == {}
    assert updated[0].stop == "max_extra_trials"


def test_two_conditions_share_one_round_and_stop_apart() -> None:
    wide = _condition("a", "b")
    wide = ActiveCondition(
        "release",
        "wide",
        ">=",
        0.8,
        0.95,
        200,
        wide.cases,
    )
    narrow = ActiveCondition(
        "release",
        "narrow",
        ">=",
        0.9,
        0.95,
        0,
        (("functional", "b"),),
    )
    counted = {("functional", "a"): 2, ("functional", "b"): 2}
    highest = {("functional", "a"): 2, ("functional", "b"): 2}
    attempts, updated = plan_round((wide, narrow), counted, highest)
    assert attempts == {("functional", "a"): 3, ("functional", "b"): 3}
    by_id = {item.condition_id: item for item in updated}
    assert by_id["narrow"].stop == "max_extra_trials"
    assert by_id["wide"].stop is None


def test_a_stopped_condition_adds_nothing() -> None:
    done = _condition("a", "b", stop="decided")
    attempts, updated = plan_round((done,), {}, {})
    assert attempts == {}
    assert updated == (done,)


def test_an_even_condition_waits_while_another_is_padded() -> None:
    short = _condition("a", "b")
    even = ActiveCondition(
        "staging",
        "other",
        ">=",
        0.5,
        0.95,
        200,
        (("functional", "c"), ("functional", "d")),
    )
    counted = {
        ("functional", "a"): 1,
        ("functional", "b"): 2,
        ("functional", "c"): 2,
        ("functional", "d"): 2,
    }
    highest = dict(counted.items())
    attempts, updated = plan_round((short, even), counted, highest)
    assert attempts == {("functional", "a"): 2}
    assert all(item.stop is None for item in updated)


def _gate(**kwargs: object) -> GateFile:
    fields: dict[str, object] = {
        "version": 1,
        "gate": "release",
        "conditions": [
            ThresholdCondition(id="success", metric="task_success_rate", op=">=", value=0.8)
        ],
    }
    fields.update(kwargs)
    return GateFile.model_validate(fields)


def test_each_kind_of_condition_says_why_it_was_not_rerun() -> None:
    gate = _gate()
    point = gate.model_copy(update={"decision_mode": "point"})
    rate = ThresholdCondition(id="s", metric="task_success_rate", op=">=", value=0.8)
    assert "point mode" in not_rerunnable_reason(rate, point)
    baseline = BaselineCondition(
        id="b", metric="task_success_rate", compare="baseline", max_regression=0.05
    )
    assert "on_not_significant" in not_rerunnable_reason(baseline, gate)
    count = ZeroToleranceCondition(id="z", type="zero_tolerance", metric="policy_violations")
    assert "count" in not_rerunnable_reason(count, gate)
    per_case = ThresholdCondition(id="k", metric="pass_at_k", op=">=", value=0.8)
    assert "fraction of cases" in not_rerunnable_reason(per_case, gate)
    same = ThresholdCondition(id="e", metric="task_success_rate", op="==", value=1)
    assert "equality" in not_rerunnable_reason(same, gate)
    latency = ThresholdCondition(id="p", metric="latency_p95_ms", op="<=", value=10)
    assert "not a trial success rate" in not_rerunnable_reason(latency, gate)


_RATE = ThresholdCondition(id="success", metric="task_success_rate", op=">=", value=0.8)
_OPEN = ConditionResult(id="success", expected=">= 0.8", outcome=ConditionOutcome.INCONCLUSIVE)


def _noted(stop: str | None = "decided", added: int = 4, rounds: int = 1) -> NotedCondition:
    return NotedCondition(
        gate_name="release",
        condition_id="success",
        stop=stop,  # type: ignore[arg-type]
        added=added,
        rounds=rounds,
    )


def test_a_check_warns_when_a_condition_cannot_be_rerun_or_the_rerun_is_skipped() -> None:
    latency = ConditionResult(
        id="latency",
        expected="<= 10",
        outcome=ConditionOutcome.INCONCLUSIVE,
    )
    conditions = (
        ThresholdCondition(id="latency", metric="latency_p95_ms", op="<=", value=10),
        _RATE,
    )
    warnings: list[str] = []
    kept = _with_reruns(
        (latency, _OPEN), _gate(), conditions, (), {}, RerunReport(), warnings, skip_rerun=False
    )
    assert kept[0].rerun_stop == "not_rerunnable"
    assert any("not a trial success rate" in item for item in warnings)
    skipped: list[str] = []
    _with_reruns((_OPEN,), _gate(), (_RATE,), (), {}, RerunReport(), skipped, skip_rerun=True)
    assert skipped == ["rerun skipped for this check"]
    quiet: list[str] = []
    decided = _OPEN.model_copy(update={"outcome": ConditionOutcome.PASS})
    _with_reruns((decided,), _gate(), (_RATE,), (), {}, RerunReport(), quiet, skip_rerun=True)
    assert quiet == []


def test_a_stored_rerun_is_used_even_when_this_check_skips_the_rerun(monkeypatch) -> None:
    from agenttrust_core.gates.values import Observed

    rows = tuple((1.0,) * 40 for _ in range(4))
    monkeypatch.setattr(
        "agenttrust_core.gates.observe",
        lambda *_args, **_kwargs: Observed(1.0, 160, 4, rows=rows),
    )
    rerun = RerunReport(conditions=(_noted(),))
    warnings: list[str] = []
    passed = _with_reruns((_OPEN,), _gate(), (_RATE,), (), {}, rerun, warnings, skip_rerun=True)
    assert passed[0].outcome is ConditionOutcome.PASS
    assert passed[0].rerun_stop == "decided"
    assert warnings == []


def test_a_campaign_condition_keeps_its_interval_and_says_why() -> None:
    warnings: list[str] = []
    rerun = RerunReport(conditions=(_noted("not_rerunnable", 0, 0),))
    kept = _with_reruns((_OPEN,), _gate(), (_RATE,), (), {}, rerun, warnings, skip_rerun=False)
    assert kept[0].outcome is ConditionOutcome.INCONCLUSIVE
    assert kept[0].rerun_stop == "not_rerunnable"
    assert warnings == [CAMPAIGN_NOT_RERUN]


def test_uneven_cases_are_decided_on_the_trials_every_case_has() -> None:
    # Three cases with 40 passing trials and one that errored after 12: the
    # decision looks at round 12, where the sequence is still valid.
    rows = ((1.0,) * 40, (1.0,) * 40, (1.0,) * 40, (1.0,) * 12)
    stopped = sequence_result(
        _OPEN, rows, op=">=", threshold=0.8, confidence=0.95, noted=_noted("trial_error")
    )
    assert stopped.outcome is ConditionOutcome.INCONCLUSIVE
    assert stopped.n == 48
    assert stopped.reason is not None
    assert "the first 12 trials of each case" in stopped.reason
    assert "rerun stopped (trial_error)" in stopped.reason
    even = tuple((1.0,) * 40 for _ in range(4))
    passed = sequence_result(
        _OPEN, even, op=">=", threshold=0.8, confidence=0.95, noted=_noted("cancelled")
    )
    assert passed.outcome is ConditionOutcome.PASS
    assert passed.rerun_stop == "decided"


def test_without_0_1_trials_on_every_case_the_rerun_stays_inconclusive() -> None:
    passing = _OPEN.model_copy(update={"outcome": ConditionOutcome.PASS})
    for rows in ((), ((1.0, 1.0), ()), ((0.5, 1.0), (1.0, 1.0))):
        kept = sequence_result(
            passing, rows, op=">=", threshold=0.8, confidence=0.95, noted=_noted("cancelled", 3)
        )
        assert kept.outcome is ConditionOutcome.INCONCLUSIVE
        assert kept.rerun_stop == "cancelled"
        assert kept.extra_trials == 3


def test_a_rerun_without_rows_stays_inconclusive(monkeypatch) -> None:
    from agenttrust_core.gates import _sequence

    monkeypatch.setattr("agenttrust_core.gates.observe", lambda *_args, **_kwargs: None)
    copied = _sequence(_OPEN, _RATE, (), {}, _gate(), _noted("cassette_missing", 1, 1))
    assert copied.outcome is ConditionOutcome.INCONCLUSIVE
    assert copied.rerun_stop == "cassette_missing"
    assert copied.extra_trials == 1
    assert copied.extra_rounds == 1
