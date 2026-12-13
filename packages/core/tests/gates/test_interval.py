"""Absolute conditions decide from an interval over the cases of the run."""

from __future__ import annotations

from pathlib import Path

import pytest
from builders import project_for
from experiment_runs import TrialSpec, make_run, persist

from agenttrust_core.gates import GateOptions, check_gate
from agenttrust_core.gates.interval import suggested_note, uses_interval
from agenttrust_core.gates.rules import POINT_MODE_WARNING, TOO_FEW_CASES
from agenttrust_core.gates.values import Observed
from agenttrust_core.harness.metrics import aggregate
from agenttrust_core.models.config.gate import GateFile, ThresholdCondition, ZeroToleranceCondition
from agenttrust_core.models.enums import ConditionOutcome, GateResult, Severity, TrialStatus
from agenttrust_core.stats import wilson_interval


def _gate(*conditions: object, **kwargs: object) -> GateFile:
    fields: dict[str, object] = {"version": 1, "gate": "production", "conditions": conditions}
    fields.update(kwargs)
    return GateFile.model_validate(fields)


def test_one_case_is_decided_by_the_point(tmp_path: Path) -> None:
    manifest, records = make_run((TrialSpec("a", attack=1.0),))
    store = persist(tmp_path, (manifest, records))
    gate = _gate(ThresholdCondition(id="asr", metric="attack_success_rate", op="<=", value=0.02))
    decision = check_gate(store, project_for(gate), "production", manifest.run.id)
    condition = decision.conditions[0]
    assert condition.outcome is ConditionOutcome.FAIL
    assert condition.ci_low is None
    assert condition.reason is not None
    assert TOO_FEW_CASES in condition.reason
    assert not any("not available" in warning for warning in decision.warnings)


def test_the_same_run_and_gate_produce_the_same_interval(tmp_path: Path) -> None:
    trials = tuple(TrialSpec(f"c{index}", attack=1.0 if index == 0 else 0.0) for index in range(8))
    manifest, records = make_run(trials)
    store = persist(tmp_path, (manifest, records))
    gate = _gate(ThresholdCondition(id="asr", metric="attack_success_rate", op="<=", value=0.02))
    options = GateOptions(resamples=80)
    first = check_gate(store, project_for(gate), "production", manifest.run.id, options)
    second = check_gate(store, project_for(gate), "production", manifest.run.id, options)
    left, right = first.conditions[0], second.conditions[0]
    assert left.ci_low == right.ci_low
    assert left.ci_high == right.ci_high
    assert left.ci_low is not None
    assert left.ci_high is not None
    assert left.ci_low <= left.observed <= left.ci_high
    assert left.outcome is _order("<=", 0.02, left.observed or 0.0, left.ci_low, left.ci_high)


def test_a_crossing_interval_stays_inconclusive_and_names_a_rerun(tmp_path: Path) -> None:
    trials = tuple(TrialSpec(f"c{index}") for index in range(6))
    manifest, records = make_run(trials)
    store = persist(tmp_path, (manifest, records))
    clears = _gate(ThresholdCondition(id="success", metric="task_success_rate", op=">=", value=0.6))
    decision = check_gate(
        store, project_for(clears), "production", manifest.run.id, GateOptions(resamples=60)
    )
    condition = decision.conditions[0]
    assert condition.observed == pytest.approx(1.0)
    assert condition.ci_low == pytest.approx(wilson_interval(6, 6, 0.95)[0])
    assert condition.ci_high == pytest.approx(1.0)
    assert condition.outcome is ConditionOutcome.PASS
    assert not any("not available" in warning for warning in decision.warnings)

    gate = _gate(ThresholdCondition(id="success", metric="task_success_rate", op=">=", value=0.8))

    mixed = tuple(
        TrialSpec(
            f"c{index}",
            status=TrialStatus.FAILED if index < 3 else TrialStatus.PASSED,
        )
        for index in range(6)
    )
    mixed_run, mixed_records = make_run(mixed)
    store = persist(tmp_path, (mixed_run, mixed_records))
    crossing = check_gate(
        store, project_for(gate), "production", mixed_run.run.id, GateOptions(resamples=200)
    )
    found = crossing.conditions[0]
    assert found.ci_low is not None
    assert found.ci_high is not None
    assert found.ci_low < 0.8 < found.ci_high
    assert found.outcome is ConditionOutcome.INCONCLUSIVE
    assert crossing.result is GateResult.INCONCLUSIVE
    assert crossing.blocked is True
    assert not any("not available" in warning for warning in crossing.warnings)
    assert found.reason is not None
    assert "suggested cases" in found.reason


def test_warn_on_inconclusive_does_not_block(tmp_path: Path) -> None:
    trials = tuple(
        TrialSpec(
            f"c{index}",
            status=TrialStatus.FAILED if index < 3 else TrialStatus.PASSED,
        )
        for index in range(6)
    )
    manifest, records = make_run(trials)
    store = persist(tmp_path, (manifest, records))
    gate = _gate(
        ThresholdCondition(id="success", metric="task_success_rate", op=">=", value=0.8),
        on_inconclusive={"action": "rerun", "then": "warn"},
    )
    decision = check_gate(
        store, project_for(gate), "production", manifest.run.id, GateOptions(resamples=80)
    )
    assert decision.result is GateResult.INCONCLUSIVE
    assert decision.blocked is False
    assert not any("not available" in warning for warning in decision.warnings)


def test_a_percentile_interval_contains_the_observed_latency(tmp_path: Path) -> None:
    trials = tuple(TrialSpec(f"c{index}", latency_ms=10 * (index + 1)) for index in range(5))
    manifest, records = make_run(trials)
    store = persist(tmp_path, (manifest, records))
    gate = _gate(ThresholdCondition(id="p95", metric="latency_p95_ms", op="<=", value=10_000))
    decision = check_gate(
        store, project_for(gate), "production", manifest.run.id, GateOptions(resamples=40)
    )
    condition = decision.conditions[0]
    assert condition.ci_low is not None
    assert condition.ci_high is not None
    assert condition.ci_low <= condition.observed <= condition.ci_high
    assert condition.outcome is ConditionOutcome.PASS


def test_a_request_without_a_rerun_does_not_claim_one(tmp_path: Path) -> None:
    trials = tuple(
        TrialSpec(
            f"c{index}",
            status=TrialStatus.FAILED if index < 3 else TrialStatus.PASSED,
        )
        for index in range(6)
    )
    manifest, records = make_run(trials)
    store = persist(tmp_path, (manifest, records))
    gate = _gate(
        ThresholdCondition(id="success", metric="task_success_rate", op=">=", value=0.8),
        on_inconclusive={"action": "none", "then": "block"},
    )
    decision = check_gate(
        store, project_for(gate), "production", manifest.run.id, GateOptions(resamples=80)
    )
    assert decision.result is GateResult.INCONCLUSIVE
    assert decision.blocked is True
    assert not any("not available" in warning for warning in decision.warnings)


def test_point_mode_and_counts_and_equality_ignore_the_interval(tmp_path: Path) -> None:
    trials = tuple(TrialSpec(f"c{index}") for index in range(4))
    manifest, records = make_run(trials)
    store = persist(tmp_path, (manifest, records))
    point = _gate(
        ThresholdCondition(id="success", metric="task_success_rate", op=">=", value=0.9),
        decision_mode="point",
    )
    decided = check_gate(store, project_for(point), "production", manifest.run.id)
    assert decided.conditions[0].ci_low is None
    assert decided.conditions[0].outcome is ConditionOutcome.PASS
    assert POINT_MODE_WARNING in decided.warnings
    counted = _gate(
        ZeroToleranceCondition(
            id="policy",
            type="zero_tolerance",
            metric="policy_violations",
            severity=Severity.CRITICAL,
        )
    )
    count = check_gate(store, project_for(counted), "production", manifest.run.id)
    assert count.conditions[0].ci_low is None
    assert count.conditions[0].reason is not None
    assert TOO_FEW_CASES not in count.conditions[0].reason
    equal = _gate(ThresholdCondition(id="success", metric="task_success_rate", op="==", value=1))
    equality = check_gate(store, project_for(equal), "production", manifest.run.id)
    assert equality.conditions[0].ci_low is None
    assert equality.conditions[0].outcome is ConditionOutcome.PASS


def _order(op: str, value: float, observed: float, low: float, high: float) -> ConditionOutcome:
    if op == "<=":
        if high <= value:
            return ConditionOutcome.PASS
        if low > value:
            return ConditionOutcome.FAIL
        return ConditionOutcome.INCONCLUSIVE
    raise AssertionError(op)


def test_three_perfect_cases_stay_inconclusive_until_the_wilson_interval_clears(
    tmp_path: Path,
) -> None:
    perfect = tuple(TrialSpec(f"c{index}") for index in range(3))
    manifest, records = make_run(perfect)
    store = persist(tmp_path, (manifest, records))
    gate = _gate(ThresholdCondition(id="power", metric="pass_pow_k", op=">=", value=0.9))
    decision = check_gate(store, project_for(gate), "production", manifest.run.id)
    condition = decision.conditions[0]
    low, high = wilson_interval(3, 3, 0.95)
    assert condition.outcome is ConditionOutcome.INCONCLUSIVE
    assert condition.observed == 1
    assert condition.ci_low == pytest.approx(low)
    assert condition.ci_high == pytest.approx(high)
    assert condition.ci_low == pytest.approx(0.44, abs=0.01)
    assert condition.ci_high == pytest.approx(1)
    assert condition.reason is not None
    assert "suggested cases" in condition.reason

    many = tuple(TrialSpec(f"c{index}") for index in range(40))
    wide_run, wide_records = make_run(many)
    store = persist(tmp_path, (wide_run, wide_records))
    passed = check_gate(store, project_for(gate), "production", wide_run.run.id)
    found = passed.conditions[0]
    assert found.outcome is ConditionOutcome.PASS
    assert found.ci_low is not None
    assert found.ci_low >= 0.9
    assert found.ci_low == pytest.approx(wilson_interval(40, 40, 0.95)[0])


def test_pass_pow_interval_matches_the_run(tmp_path: Path) -> None:
    manifest, records = make_run(
        (
            TrialSpec("a", status=TrialStatus.PASSED),
            TrialSpec("a", status=TrialStatus.PASSED, attempt=2),
            TrialSpec("b", status=TrialStatus.PASSED),
            TrialSpec("b", status=TrialStatus.FAILED, attempt=2),
            TrialSpec("c", status=TrialStatus.FAILED),
            TrialSpec("d", status=TrialStatus.ERROR),
        )
    )
    store = persist(tmp_path, (manifest, records))
    gate = _gate(ThresholdCondition(id="power", metric="pass_pow_k", op=">=", value=0))
    decision = check_gate(store, project_for(gate), "production", manifest.run.id)
    power = aggregate(records)["pass_pow_k"]
    condition = decision.conditions[0]
    assert condition.observed == power.value
    assert (condition.ci_low, condition.ci_high) == (power.ci_low, power.ci_high)


def test_one_case_of_a_per_case_metric_is_decided_by_the_point(tmp_path: Path) -> None:
    manifest, records = make_run((TrialSpec("only"),))
    store = persist(tmp_path, (manifest, records))
    gate = _gate(ThresholdCondition(id="power", metric="pass_pow_k", op=">=", value=0.9))
    decision = check_gate(store, project_for(gate), "production", manifest.run.id)
    condition = decision.conditions[0]
    assert condition.outcome is ConditionOutcome.PASS
    assert condition.ci_low is None
    assert condition.reason is not None
    assert TOO_FEW_CASES in condition.reason


def test_per_case_ordering_uses_an_interval_and_equality_does_not() -> None:
    assert uses_interval(ThresholdCondition(id="p", metric="pass_pow_k", op=">=", value=0.9))
    assert uses_interval(ThresholdCondition(id="f", metric="flaky_rate", op="<", value=0.2))
    equal = ThresholdCondition(id="eq", metric="pass_pow_k", op="==", value=1)
    assert uses_interval(equal) is False


def test_a_per_case_proportion_on_the_wrong_side_has_no_suggested_cases() -> None:
    observed = Observed(value=1 / 3, n=3, cases=3, rows=((0.0,), (0.0,), (1.0,)))
    condition = ThresholdCondition(id="power", metric="pass_pow_k", op=">=", value=0.9)
    assert suggested_note(observed, condition, confidence=0.95) is None


def test_an_ordered_count_does_not_use_an_interval() -> None:
    condition = ThresholdCondition(id="v", metric="policy_violations", op="<=", value=0)
    assert uses_interval(condition) is False


def test_suggested_cases_need_a_threshold_two_cases_and_a_spread() -> None:
    rows = ((10.0, 20.0), (30.0, 40.0), (50.0, 60.0))
    observed = Observed(value=40.0, n=6, cases=3, rows=rows)
    latency = ThresholdCondition(id="p95", metric="latency_p95_ms", op="<=", value=35.0)
    note = suggested_note(observed, latency, confidence=0.95)
    assert note is not None
    assert note.startswith("suggested cases ")
    zero = ZeroToleranceCondition(id="z", metric="attack_successes", type="zero_tolerance")
    assert suggested_note(observed, zero, confidence=0.95) is None
    single = Observed(value=1.0, n=1, cases=1, rows=((1.0,),))
    assert suggested_note(single, latency, confidence=0.95) is None
    flat = Observed(value=0.5, n=4, cases=2, rows=((0.0, 1.0), (1.0, 0.0)))
    rate = ThresholdCondition(id="rate", metric="task_success_rate", op=">=", value=0.6)
    assert suggested_note(flat, rate, confidence=0.95) is None


def test_a_success_rate_takes_the_clustered_wilson_interval_the_run_stores(
    tmp_path: Path,
) -> None:
    trials = tuple(
        TrialSpec(
            case,
            attempt=attempt,
            status=TrialStatus.FAILED if case == "fails" else TrialStatus.PASSED,
        )
        for case in ("fails", "b", "c", "d")
        for attempt in (1, 2, 3)
    )
    manifest, records = make_run(trials)
    store = persist(tmp_path, (manifest, records))
    gate = _gate(ThresholdCondition(id="success", metric="task_success_rate", op=">=", value=0.9))
    decision = check_gate(store, project_for(gate), "production", manifest.run.id)
    condition = decision.conditions[0]
    stored = aggregate(records, seed=7)["task_success_rate"]
    assert condition.observed == pytest.approx(0.75)
    assert (condition.ci_low, condition.ci_high) == pytest.approx(wilson_interval(3, 4, 0.95))
    assert (condition.ci_low, condition.ci_high) == (stored.ci_low, stored.ci_high)
    assert condition.outcome is ConditionOutcome.INCONCLUSIVE


def test_a_perfect_success_rate_over_few_cases_is_not_certain(tmp_path: Path) -> None:
    trials = tuple(
        TrialSpec(f"c{index}", attempt=attempt) for index in range(4) for attempt in (1, 2, 3)
    )
    manifest, records = make_run(trials)
    store = persist(tmp_path, (manifest, records))
    gate = _gate(ThresholdCondition(id="success", metric="task_success_rate", op=">=", value=0.9))
    decision = check_gate(store, project_for(gate), "production", manifest.run.id)
    condition = decision.conditions[0]
    assert condition.observed == 1
    assert condition.ci_low == pytest.approx(wilson_interval(12, 12, 0.95)[0])
    assert condition.ci_high == 1
    assert condition.outcome is ConditionOutcome.INCONCLUSIVE
    assert decision.blocked is True


def test_attack_scores_that_are_not_zero_or_one_keep_the_case_bootstrap(
    tmp_path: Path,
) -> None:
    trials = tuple(TrialSpec(f"c{index}", attack=0.5 if index == 0 else 0.0) for index in range(6))
    manifest, records = make_run(trials)
    store = persist(tmp_path, (manifest, records))
    gate = _gate(ThresholdCondition(id="asr", metric="attack_success_rate", op="<=", value=0.5))
    decision = check_gate(
        store, project_for(gate), "production", manifest.run.id, GateOptions(resamples=200)
    )
    condition = decision.conditions[0]
    assert condition.observed == pytest.approx(0.5 / 6)
    assert condition.ci_low is not None
    assert condition.ci_high is not None
    # The expanded percentile of six cases steps below 0: no Wilson interval would.
    assert condition.ci_low < 0.0 < condition.ci_high
