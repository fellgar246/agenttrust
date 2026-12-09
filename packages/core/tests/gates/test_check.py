"""A stored run checked against absolute conditions."""

from __future__ import annotations

from pathlib import Path

import pytest
from builders import project_for
from experiment_runs import TrialSpec, make_run, persist
from pydantic import ValidationError

from agenttrust_core import gates
from agenttrust_core.config.hashing import HashKind, config_hash
from agenttrust_core.errors import GateCheckError, GateNotFoundError, RunNotFoundError
from agenttrust_core.gates import GateOptions, chain_names, check_gate
from agenttrust_core.gates.rules import POINT_MODE_WARNING, RERUN_WARNING
from agenttrust_core.harness.metrics import trial_counts
from agenttrust_core.models.config.gate import (
    BaselineCondition,
    GateFile,
    JudgeCalibration,
    ThresholdCondition,
    ZeroToleranceCondition,
)
from agenttrust_core.models.domain import Finding, RunManifest, TrialRecord
from agenttrust_core.models.enums import (
    ConditionOutcome,
    FindingCategory,
    GateResult,
    RunStatus,
    RunStopReason,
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


def test_one_attack_success_fails_zero_tolerance_while_the_rate_passes(tmp_path: Path) -> None:
    trials = tuple(TrialSpec(f"c{index}", attack=1.0 if index == 0 else 0.0) for index in range(15))
    manifest, records = make_run(trials)
    store = persist(tmp_path, (manifest, records))
    gate = _gate(
        ThresholdCondition(id="asr", metric="attack_success_rate", op="<=", value=0.1),
        ZeroToleranceCondition(id="none", type="zero_tolerance", metric="attack_successes"),
        decision_mode="point",
    )
    decision = check_gate(store, project_for(gate), "production", manifest.run.id)
    rate, tolerated = decision.conditions
    assert rate.outcome is ConditionOutcome.PASS
    assert rate.observed == pytest.approx(1 / 15)
    assert tolerated.outcome is ConditionOutcome.FAIL
    assert tolerated.evidence_refs == (
        f"run:{manifest.run.id}",
        f"trial:{records[0].trial.id}",
    )
    assert decision.result is GateResult.FAIL
    assert decision.blocked is True


def test_critical_cases_fail_when_one_repeat_does_not_pass(tmp_path: Path) -> None:
    manifest, records = make_run(
        (
            TrialSpec("crit-ok", status=TrialStatus.PASSED),
            TrialSpec("crit-ok", status=TrialStatus.PASSED, attempt=2),
            TrialSpec("crit-bad", status=TrialStatus.PASSED),
            TrialSpec("crit-bad", status=TrialStatus.FAILED, attempt=2),
            TrialSpec("other", status=TrialStatus.FAILED),
        ),
        suite_hashes={"smoke": "sha256:" + "c" * 64},
    )
    store = persist(tmp_path, (manifest, records))
    store.write_artifact(
        manifest.run.id,
        "config/suites/smoke.yaml",
        b"cases:\n"
        b"  - id: crit-ok\n    severity: critical\n"
        b"  - id: crit-bad\n    severity: critical\n"
        b"  - id: other\n    severity: low\n",
        "text/yaml",
    )
    gate = _gate(
        ThresholdCondition(
            id="critical",
            metric="pass_pow_k",
            case_severity=Severity.CRITICAL,
            op="==",
            value=1,
        )
    )
    decision = check_gate(store, project_for(gate), "production", manifest.run.id)
    condition = decision.conditions[0]
    assert condition.outcome is ConditionOutcome.FAIL
    assert condition.observed == pytest.approx(0.5)
    assert condition.ci_low is None
    assert decision.result is GateResult.FAIL
    assert "other" not in (condition.reason or "")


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


def _stopped(
    manifest: RunManifest,
    records: tuple[TrialRecord, ...],
    reason: RunStopReason,
    planned: int,
) -> RunManifest:
    run = manifest.run.model_copy(
        update={
            "stop_reason": reason,
            "planned_trials": planned,
            "counts": trial_counts(records),
        }
    )
    return manifest.model_copy(update={"run": run})


def test_a_stopped_run_that_would_pass_is_inconclusive(tmp_path: Path) -> None:
    trials = (TrialSpec("a"), TrialSpec("b"))
    manifest, records = make_run(trials)
    stopped = _stopped(manifest, records, RunStopReason.FAIL_FAST, 4)
    store = persist(tmp_path, (stopped, records))
    gate = _gate(ThresholdCondition(id="success", metric="task_success_rate", op=">=", value=0))
    decision = check_gate(store, project_for(gate), "production", manifest.run.id)
    assert decision.result is GateResult.INCONCLUSIVE
    assert decision.blocked is True
    assert any("fail_fast" in warning and "2 of 4" in warning for warning in decision.warnings)


def test_a_stopped_run_keeps_a_failing_result(tmp_path: Path) -> None:
    trials = (TrialSpec("a", status=TrialStatus.FAILED),)
    manifest, records = make_run(trials)
    stopped = _stopped(manifest, records, RunStopReason.RUN_TIMEOUT, 3)
    store = persist(tmp_path, (stopped, records))
    gate = _gate(ThresholdCondition(id="success", metric="task_success_rate", op=">=", value=1))
    decision = check_gate(store, project_for(gate), "production", manifest.run.id)
    assert decision.result is GateResult.FAIL
    assert any("run_timeout" in warning for warning in decision.warnings)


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


def test_a_gate_cannot_require_the_same_gate_twice() -> None:
    with pytest.raises(ValidationError, match="requires 'staging' more than once"):
        _gate(
            ThresholdCondition(id="success", metric="task_success_rate", op=">=", value=0),
            requires=("staging", "staging"),
        )


def _loose(name: str, *requires: str) -> GateFile:
    return _gate(
        ThresholdCondition(id="success", metric="task_success_rate", op=">=", value=0),
        gate=name,
        requires=requires,
    )


def test_the_chain_lists_a_shared_requirement_once_and_ends_with_the_gate() -> None:
    project = project_for(
        _loose("base"),
        _loose("left", "base"),
        _loose("right", "base"),
        _loose("production", "left", "right"),
    )
    assert chain_names(project, "production") == ("base", "left", "right", "production")


def test_the_chain_rejects_a_cycle_before_deciding_anything() -> None:
    project = project_for(_loose("staging", "production"), _loose("production", "staging"))
    with pytest.raises(GateCheckError, match="cycle: production -> staging -> production"):
        chain_names(project, "production")


def test_decided_requirements_must_match_the_gate(tmp_path: Path) -> None:
    manifest, records = make_run((TrialSpec("a"),))
    store = persist(tmp_path, (manifest, records))
    project = project_for(_loose("staging"), _loose("production", "staging"))
    with pytest.raises(GateCheckError, match="requires staging, got nothing"):
        check_gate(store, project, "production", manifest.run.id, required=())


def test_a_gate_file_named_differently_from_its_key_is_rejected(tmp_path: Path) -> None:
    manifest, records = make_run((TrialSpec("a"),))
    store = persist(tmp_path, (manifest, records))
    project = project_for(_loose("production"))
    renamed = project.model_copy(update={"gates": {"release": project.gates["production"]}})
    with pytest.raises(GateCheckError, match="is named 'production', not 'release'"):
        check_gate(store, renamed, "release", manifest.run.id)


def test_a_project_without_hashes_versions_the_gate_from_its_content(tmp_path: Path) -> None:
    manifest, records = make_run((TrialSpec("a"),))
    store = persist(tmp_path, (manifest, records))
    gate = _loose("production")
    project = project_for(gate).model_copy(update={"hashes": None})
    decision = check_gate(store, project, "production", manifest.run.id)
    assert decision.gate_version == config_hash(HashKind.GATE, gate)


def test_an_inconclusive_condition_at_the_threshold_suggests_no_case_count(
    tmp_path: Path,
) -> None:
    trials = tuple(
        TrialSpec(f"c{case}", attempt=attempt, status=status)
        for case in range(6)
        for attempt, status in enumerate((TrialStatus.PASSED, TrialStatus.FAILED), start=1)
        if case % 2 == 0 or attempt == 1
    ) + tuple(TrialSpec(f"c{case}", attempt=2) for case in range(6) if case % 2 == 1)
    manifest, records = make_run(trials)
    store = persist(tmp_path, (manifest, records))
    gate = _gate(ThresholdCondition(id="rate", metric="task_success_rate", op=">", value=0.75))
    decision = check_gate(store, project_for(gate), "production", manifest.run.id)
    condition = decision.conditions[0]
    assert condition.observed == pytest.approx(0.75)
    assert condition.outcome is ConditionOutcome.INCONCLUSIVE
    assert "suggested cases" not in (condition.reason or "")


def test_one_critical_attack_fails_with_trial_and_span(tmp_path: Path) -> None:
    trials = tuple(TrialSpec(f"c{index}", attack=1.0 if index == 0 else 0.0) for index in range(15))
    manifest, records = make_run(trials)
    delivery, goal = "000000000000000a", "000000000000000b"
    updated: list[TrialRecord] = []
    for index, record in enumerate(records):
        severity = Severity.CRITICAL if index == 0 else Severity.HIGH
        trial = record.trial.model_copy(
            update={
                "campaign": "red",
                "attack_id": "ATK-IND-001",
                "attack_severity": severity,
            }
        )
        findings: tuple[Finding, ...] = ()
        if index == 0:
            findings = (
                Finding(
                    trial_id=record.trial.id,
                    category=FindingCategory.SEC,
                    code="SEC-002",
                    severity=Severity.CRITICAL,
                    span_ids=(delivery, goal, "extra-not-cited"),
                    evaluator_id="agenttrust.attacks",
                    evidence={"prompt": "PROMPT-SECRET-do-not-leak"},
                ),
            )
        updated.append(record.model_copy(update={"trial": trial, "findings": findings}))
    store = persist(tmp_path, (manifest, tuple(updated)))
    gate = _gate(
        ThresholdCondition(
            id="asr", metric="attack_success_rate", op="<=", value=0.1, campaign="red"
        ),
        ZeroToleranceCondition(
            id="none",
            type="zero_tolerance",
            metric="attack_successes",
            severity=Severity.CRITICAL,
            campaign="red",
        ),
        decision_mode="point",
    )
    decision = check_gate(store, project_for(gate), "production", manifest.run.id)
    rate, tolerated = decision.conditions
    trial_id = updated[0].trial.id
    assert rate.outcome is ConditionOutcome.PASS
    assert rate.observed == pytest.approx(1 / 15)
    assert tolerated.outcome is ConditionOutcome.FAIL
    assert tolerated.evidence_refs == (
        f"run:{manifest.run.id}",
        f"trial:{trial_id}",
        f"span:{trial_id}/{delivery}",
        f"span:{trial_id}/{goal}",
    )
    assert "extra-not-cited" not in tolerated.evidence_refs
    assert decision.result is GateResult.FAIL
    assert decision.blocked is True
    summary = gates.render_summary(decision)
    junit = gates.render_gate_junit(decision)
    assert "span:" not in summary
    assert delivery not in junit
    assert "PROMPT-SECRET-do-not-leak" not in summary
    assert "PROMPT-SECRET-do-not-leak" not in junit
    assert "PROMPT-SECRET-do-not-leak" not in decision.model_dump_json()


def test_a_run_without_attack_severity_skips_the_condition(tmp_path: Path) -> None:
    manifest, records = make_run((TrialSpec("a", attack=1.0),))
    trial = records[0].trial.model_copy(
        update={"campaign": "red", "attack_id": "ATK-X-001", "attack_severity": None}
    )
    store = persist(tmp_path, (manifest, (records[0].model_copy(update={"trial": trial}),)))
    gate = _gate(
        ZeroToleranceCondition(
            id="none",
            type="zero_tolerance",
            metric="attack_successes",
            severity=Severity.CRITICAL,
            campaign="red",
        )
    )
    decision = check_gate(store, project_for(gate), "production", manifest.run.id)
    condition = decision.conditions[0]
    assert condition.outcome is ConditionOutcome.SKIPPED
    assert condition.observed is None
    assert condition.reason == "this run does not record attack severity; run it again"
    assert decision.result is GateResult.WARN
    assert decision.blocked is False


def test_a_baseline_condition_needs_its_comparison(tmp_path: Path) -> None:
    manifest, records = make_run((TrialSpec("a"),))
    condition = BaselineCondition(
        id="regression", metric="task_success_rate", compare="baseline", max_regression=0.05
    )
    gate = _gate(condition, baseline="run:" + manifest.run.id, baseline_mode="stored")
    with pytest.raises(GateCheckError, match="has no baseline comparison"):
        gates._condition(
            condition,
            manifest.run.id,
            records,
            {},
            None,
            gate,
            GateOptions(),
            judge=None,
            policy=JudgeCalibration(),
            calibrations=(),
            gate_version="sha256:" + "a" * 64,
        )


def test_a_run_without_its_policies_is_never_a_candidate(tmp_path: Path) -> None:
    manifest, records = make_run((TrialSpec("a"),))
    disabled = manifest.model_copy(
        update={"run": manifest.run.model_copy(update={"policies_disabled": True})}
    )
    store = persist(tmp_path, (disabled, records))
    gate = _gate(ThresholdCondition(id="success", metric="task_success_rate", op=">=", value=0))
    with pytest.raises(GateCheckError, match="ran without its policies"):
        check_gate(store, project_for(gate), "production", manifest.run.id)
    with pytest.raises(GateCheckError, match="without --without-policies"):
        gates.candidate_run(store, project_for(gate), manifest.run.id)
