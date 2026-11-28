"""A judge score is trusted only when that judge's calibration meets the gate."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from builders import project_for
from experiment_runs import TrialSpec, make_run, persist

from agenttrust_core.config.project import LoadedProject
from agenttrust_core.gates import check_gate
from agenttrust_core.gates.summary import render_summary
from agenttrust_core.models.config import GateFile, JudgeCalibration, ModelConfig
from agenttrust_core.models.config.gate import ThresholdCondition
from agenttrust_core.models.domain import JudgeCalibrationRecord
from agenttrust_core.models.enums import ConditionOutcome, GateResult
from agenttrust_core.models.ids import new_id

RUBRIC = "rubrics/refund_quality.md"


def _project(gate: GateFile, *, judge: str | None = "haiku") -> LoadedProject:
    project = project_for(gate)
    if judge is None:
        return project
    manifest = project.manifest.model_copy(
        update={"judges": {"default": ModelConfig(provider="anthropic", name=judge)}}
    )
    return project.model_copy(update={"manifest": manifest})


def _score_gate(**kwargs: object) -> GateFile:
    condition = ThresholdCondition(
        id="quality",
        metric="judge_score",
        op=">=",
        value=0.8,
        rubric=RUBRIC,
    )
    fields: dict[str, object] = {"version": 1, "gate": "production", "conditions": (condition,)}
    fields.update(kwargs)
    return GateFile.model_validate(fields)


def _record(**kwargs: object) -> JudgeCalibrationRecord:
    fields: dict[str, object] = {
        "id": new_id("cal"),
        "rubric": RUBRIC,
        "judge": "haiku",
        "state": "calibrated",
        "kappa": 0.8,
        "ci_low": 0.7,
        "ci_high": 0.9,
        "created_at": datetime(2026, 11, 1, tzinfo=UTC),
    }
    fields.update(kwargs)
    return JudgeCalibrationRecord.model_validate(fields)


def test_an_uncalibrated_judge_is_reported_and_does_not_block(tmp_path: Path) -> None:
    manifest, records = make_run((TrialSpec("a", judge=0.95),))
    store = persist(tmp_path, (manifest, records))
    gate = _score_gate()
    decision = check_gate(store, _project(gate), "production", manifest.run.id)
    condition = decision.conditions[0]
    assert condition.outcome is ConditionOutcome.WARN
    assert condition.observed == 0.95
    assert "no calibration for judge haiku" in (condition.reason or "")
    assert decision.result is GateResult.WARN
    assert decision.blocked is False
    assert decision.calibrations[0].state == "uncalibrated"
    assert decision.calibrations[0].calibration_id is None
    assert "uncalibrated" in render_summary(decision)


def test_a_failing_policy_blocks_on_the_missing_calibration(tmp_path: Path) -> None:
    manifest, records = make_run((TrialSpec("a", judge=0.95),))
    store = persist(tmp_path, (manifest, records))
    gate = _score_gate(judge_calibration=JudgeCalibration(on_uncalibrated_judge="fail"))
    decision = check_gate(store, _project(gate), "production", manifest.run.id)
    assert decision.conditions[0].outcome is ConditionOutcome.FAIL
    assert decision.result is GateResult.FAIL
    assert decision.blocked is True


def test_ignore_keeps_the_score(tmp_path: Path) -> None:
    manifest, records = make_run((TrialSpec("a", judge=0.95),))
    store = persist(tmp_path, (manifest, records))
    gate = _score_gate(judge_calibration=JudgeCalibration(on_uncalibrated_judge="ignore"))
    decision = check_gate(store, _project(gate), "production", manifest.run.id)
    assert decision.conditions[0].outcome is ConditionOutcome.PASS
    assert decision.result is GateResult.PASS
    assert decision.blocked is False
    assert decision.calibrations[0].state == "uncalibrated"


def test_a_calibration_that_meets_the_bound_lets_the_score_decide(tmp_path: Path) -> None:
    manifest, records = make_run((TrialSpec("a", judge=0.95),))
    store = persist(tmp_path, (manifest, records))
    record = _record()
    store.write_judge_calibration(record)
    gate = _score_gate()
    decision = check_gate(store, _project(gate), "production", manifest.run.id)
    assert decision.conditions[0].outcome is ConditionOutcome.PASS
    assert decision.result is GateResult.PASS
    assert decision.calibrations[0].calibration_id == record.id
    assert decision.calibrations[0].kappa == 0.8
    bare_store = persist(tmp_path / "bare", (manifest, records))
    bare = check_gate(bare_store, _project(gate), "production", manifest.run.id)
    assert bare.inputs_digest != decision.inputs_digest


def test_a_lower_bound_under_the_minimum_is_not_trusted(tmp_path: Path) -> None:
    manifest, records = make_run((TrialSpec("a", judge=0.95),))
    store = persist(tmp_path, (manifest, records))
    store.write_judge_calibration(_record(ci_low=0.4, kappa=0.5))
    gate = _score_gate()
    decision = check_gate(store, _project(gate), "production", manifest.run.id)
    assert decision.conditions[0].outcome is ConditionOutcome.WARN
    assert "below 0.6" in (decision.conditions[0].reason or "")
    assert decision.calibrations[0].state == "calibrated"


def test_a_stale_calibration_is_not_trusted(tmp_path: Path) -> None:
    manifest, records = make_run((TrialSpec("a", judge=0.95),))
    store = persist(tmp_path, (manifest, records))
    store.write_judge_calibration(_record(state="stale"))
    decision = check_gate(store, _project(_score_gate()), "production", manifest.run.id)
    assert "is stale" in (decision.conditions[0].reason or "")
    assert decision.conditions[0].outcome is ConditionOutcome.WARN


def test_a_judge_score_with_no_data_stays_skipped(tmp_path: Path) -> None:
    manifest, records = make_run((TrialSpec("a"),))
    store = persist(tmp_path, (manifest, records))
    decision = check_gate(store, _project(_score_gate()), "production", manifest.run.id)
    assert decision.conditions[0].outcome is ConditionOutcome.SKIPPED
    assert decision.calibrations == ()
