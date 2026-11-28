"""A stored run checked against absolute conditions."""

from __future__ import annotations

from pathlib import Path

import pytest
from builders import project_for
from experiment_runs import TrialSpec, make_run, persist
from pydantic import ValidationError

from agenttrust_core.errors import GateCheckError, GateNotFoundError, RunNotFoundError
from agenttrust_core.gates import check_gate
from agenttrust_core.gates.rules import POINT_MODE_WARNING, RERUN_WARNING
from agenttrust_core.models.config.gate import GateFile, ThresholdCondition, ZeroToleranceCondition
from agenttrust_core.models.enums import (
    ConditionOutcome,
    GateResult,
    RunStatus,
    Severity,
    TrialStatus,
)
from agenttrust_core.models.ids import new_id


def _gate(*conditions: object, **kwargs: object) -> GateFile:
    fields: dict[str, object] = {"version": 1, "gate": "production", "conditions": conditions}
    fields.update(kwargs)
    return GateFile.model_validate(fields)


def test_an_interval_that_crosses_the_limit_is_inconclusive(tmp_path: Path) -> None:
    trials = tuple(TrialSpec(f"c{index}", attack=1.0 if index == 0 else 0.0) for index in range(20))
    manifest, records = make_run(trials)
    store = persist(tmp_path, (manifest, records))
    gate = _gate(ThresholdCondition(id="asr", metric="attack_success_rate", op="<=", value=0.02))
    decision = check_gate(store, project_for(gate), "production", manifest.run.id)
    condition = decision.conditions[0]
    assert decision.result is GateResult.INCONCLUSIVE
    assert decision.blocked is True
    assert RERUN_WARNING in decision.warnings
    assert condition.outcome is ConditionOutcome.INCONCLUSIVE
    assert condition.observed == pytest.approx(0.05)
    assert condition.ci_low is not None
    assert condition.ci_high is not None
    assert condition.ci_low <= condition.observed <= condition.ci_high
    assert condition.reason is not None
    assert "suggested cases" in condition.reason
    assert condition.expected == "<= 0.02"
    assert condition.evidence_refs == (f"run:{manifest.run.id}",)


def test_on_fail_warn_keeps_the_failure_and_does_not_block(tmp_path: Path) -> None:
    manifest, records = make_run((TrialSpec("a", attack=1.0),))
    store = persist(tmp_path, (manifest, records))
    gate = _gate(
        ThresholdCondition(id="asr", metric="attack_success_rate", op="<=", value=0.02),
        on_fail="warn",
    )
    decision = check_gate(store, project_for(gate), "production", manifest.run.id)
    assert decision.result is GateResult.FAIL
    assert decision.blocked is False
    assert decision.conditions[0].observed == pytest.approx(1)


def test_a_metric_with_no_data_is_skipped_and_the_gate_warns(tmp_path: Path) -> None:
    manifest, records = make_run((TrialSpec("a"),))
    store = persist(tmp_path, (manifest, records))
    gate = _gate(ThresholdCondition(id="quality", metric="judge_score", op=">=", value=0.8))
    decision = check_gate(store, project_for(gate), "production", manifest.run.id)
    assert decision.result is GateResult.WARN
    assert decision.blocked is False
    assert decision.conditions[0].outcome is ConditionOutcome.SKIPPED
    assert decision.conditions[0].reason == "no data for judge_score in this run"
    assert decision.conditions[0].observed is None


def test_point_mode_warns_even_when_every_condition_passes(tmp_path: Path) -> None:
    manifest, records = make_run((TrialSpec("a"),))
    store = persist(tmp_path, (manifest, records))
    gate = _gate(
        ThresholdCondition(id="success", metric="task_success_rate", op=">=", value=0.9),
        decision_mode="point",
    )
    decision = check_gate(store, project_for(gate), "production", manifest.run.id)
    assert decision.result is GateResult.WARN
    assert decision.blocked is False
    assert decision.warnings == (POINT_MODE_WARNING,)
    assert decision.conditions[0].outcome is ConditionOutcome.PASS


def test_zero_tolerance_names_the_trial_that_violated(tmp_path: Path) -> None:
    manifest, records = make_run(
        (
            TrialSpec("clean"),
            TrialSpec("leaky", violations=(Severity.CRITICAL,)),
        )
    )
    store = persist(tmp_path, (manifest, records))
    gate = _gate(
        ZeroToleranceCondition(
            id="critical",
            type="zero_tolerance",
            metric="policy_violations",
            severity=Severity.CRITICAL,
        )
    )
    decision = check_gate(store, project_for(gate), "production", manifest.run.id)
    condition = decision.conditions[0]
    assert decision.result is GateResult.FAIL
    assert condition.observed == 1
    assert condition.evidence_refs == (
        f"run:{manifest.run.id}",
        f"trial:{records[1].trial.id}",
    )


def test_case_severity_comes_from_the_suite_snapshot(tmp_path: Path) -> None:
    manifest, records = make_run(
        (
            TrialSpec("a", status=TrialStatus.PASSED),
            TrialSpec("b", status=TrialStatus.FAILED),
        ),
        suite_hashes={"smoke": "sha256:" + "c" * 64},
    )
    store = persist(tmp_path, (manifest, records))
    store.write_artifact(
        manifest.run.id,
        "config/suites/smoke.yaml",
        b"cases:\n  - id: a\n    severity: critical\n  - id: b\n    severity: low\n",
        "text/yaml",
    )
    gate = _gate(
        ThresholdCondition(
            id="critical-pass",
            metric="task_success_rate",
            case_severity=Severity.CRITICAL,
            op=">=",
            value=0.9,
        )
    )
    decision = check_gate(store, project_for(gate), "production", manifest.run.id)
    assert decision.conditions[0].outcome is ConditionOutcome.PASS
    assert decision.conditions[0].observed == 1
    assert decision.conditions[0].n == 1
    assert "1 case" in (decision.conditions[0].reason or "")


def test_the_same_run_and_gate_decide_the_same_way(tmp_path: Path) -> None:
    manifest, records = make_run((TrialSpec("a"), TrialSpec("b", status=TrialStatus.FAILED)))
    store = persist(tmp_path, (manifest, records))
    gate = _gate(ThresholdCondition(id="success", metric="task_success_rate", op=">=", value=0.9))
    project = project_for(gate)
    first = check_gate(store, project, "production", manifest.run.id)
    second = check_gate(store, project, "production", manifest.run.id)
    assert first.model_dump(exclude={"id", "created_at"}) == second.model_dump(
        exclude={"id", "created_at"}
    )
    assert first.id != second.id
    assert first.signature is None


def test_an_unknown_gate_suggests_the_nearest_name(tmp_path: Path) -> None:
    manifest, records = make_run((TrialSpec("a"),))
    store = persist(tmp_path, (manifest, records))
    project = project_for(
        _gate(ThresholdCondition(id="success", metric="task_success_rate", op=">=", value=1))
    )
    with pytest.raises(GateNotFoundError, match="did you mean 'production'") as caught:
        check_gate(store, project, "produciton", manifest.run.id)
    assert caught.value.suggestion == "production"


def test_a_run_that_is_not_completed_cannot_be_checked(tmp_path: Path) -> None:
    manifest, records = make_run((TrialSpec("a"),), status=RunStatus.FAILED)
    store = persist(tmp_path, (manifest, records))
    gate = _gate(ThresholdCondition(id="success", metric="task_success_rate", op=">=", value=1))
    with pytest.raises(GateCheckError, match="is failed"):
        check_gate(store, project_for(gate), "production", manifest.run.id)


def test_a_run_from_another_project_is_rejected(tmp_path: Path) -> None:
    manifest, records = make_run((TrialSpec("a"),))
    store = persist(tmp_path, (manifest, records))
    gate = _gate(ThresholdCondition(id="success", metric="task_success_rate", op=">=", value=1))
    with pytest.raises(GateCheckError, match="not 'other'"):
        check_gate(store, project_for(gate, name="other"), "production", manifest.run.id)


def test_a_blocking_requirement_fails_and_blocks_the_later_gate(tmp_path: Path) -> None:
    manifest, records = make_run((TrialSpec("a", status=TrialStatus.FAILED),))
    store = persist(tmp_path, (manifest, records))
    staging = _gate(
        ThresholdCondition(id="success", metric="task_success_rate", op=">=", value=0.9),
        gate="staging",
    )
    production = _gate(
        ThresholdCondition(id="loose", metric="task_success_rate", op=">=", value=0),
        gate="production",
        requires=("staging",),
        on_fail="warn",
    )
    project = project_for(staging, production)
    staging_decision = check_gate(store, project, "staging", manifest.run.id)
    decision = check_gate(store, project, "production", manifest.run.id)
    assert staging_decision.result is GateResult.FAIL
    assert staging_decision.blocked is True
    assert decision.result is GateResult.FAIL
    assert decision.blocked is True
    requirement = decision.conditions[-1]
    assert requirement.id == "requires-staging"
    assert requirement.reason == "required gate staging blocked"
    assert requirement.evidence_refs == ("gate:staging",)
    assert decision.inputs_digest != staging_decision.inputs_digest
    assert decision.signature is None


def test_a_requirement_cycle_is_rejected(tmp_path: Path) -> None:
    manifest, records = make_run((TrialSpec("a"),))
    store = persist(tmp_path, (manifest, records))
    staging = _gate(
        ThresholdCondition(id="success", metric="task_success_rate", op=">=", value=0),
        gate="staging",
        requires=("production",),
    )
    production = _gate(
        ThresholdCondition(id="success", metric="task_success_rate", op=">=", value=0),
        gate="production",
        requires=("staging",),
    )
    with pytest.raises(GateCheckError, match="cycle: production -> staging -> production"):
        check_gate(store, project_for(staging, production), "production", manifest.run.id)


def test_a_gate_cannot_require_itself() -> None:
    with pytest.raises(ValidationError, match="cannot require itself"):
        _gate(
            ThresholdCondition(id="success", metric="task_success_rate", op=">=", value=0),
            requires=("production",),
        )


def test_a_missing_run_is_reported_by_the_store(tmp_path: Path) -> None:
    gate = _gate(ThresholdCondition(id="success", metric="task_success_rate", op=">=", value=1))
    store = persist(tmp_path)
    with pytest.raises(RunNotFoundError):
        check_gate(store, project_for(gate), "production", new_id("run"))
