"""Absolute rate and percentile conditions decide from a case bootstrap."""

from __future__ import annotations

from pathlib import Path

import pytest
from builders import project_for
from experiment_runs import TrialSpec, make_run, persist

from agenttrust_core.gates import GateOptions, check_gate
from agenttrust_core.gates.interval import suggested_note, uses_interval
from agenttrust_core.gates.rules import POINT_MODE_WARNING, RERUN_WARNING, TOO_FEW_CASES
from agenttrust_core.gates.values import Observed
from agenttrust_core.models.config.gate import GateFile, ThresholdCondition, ZeroToleranceCondition
from agenttrust_core.models.enums import ConditionOutcome, GateResult, Severity, TrialStatus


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
    assert RERUN_WARNING not in decision.warnings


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
    gate = _gate(ThresholdCondition(id="success", metric="task_success_rate", op=">=", value=0.8))
    decision = check_gate(
        store, project_for(gate), "production", manifest.run.id, GateOptions(resamples=60)
    )
    condition = decision.conditions[0]
    assert condition.observed == pytest.approx(1.0)
    assert condition.ci_low == pytest.approx(1.0)
    assert condition.ci_high == pytest.approx(1.0)
    assert condition.outcome is ConditionOutcome.PASS
    assert RERUN_WARNING not in decision.warnings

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
    assert RERUN_WARNING in crossing.warnings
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
    assert RERUN_WARNING in decision.warnings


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
    assert RERUN_WARNING not in decision.warnings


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
