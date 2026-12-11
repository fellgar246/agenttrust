"""A judge score is trusted only when that judge's calibration meets the gate."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest
from builders import project_for
from experiment_runs import TrialSpec, make_run, persist

from agenttrust_core.config.hashing import HashKind, config_hash
from agenttrust_core.config.project import LoadedFile, LoadedProject
from agenttrust_core.gates import check_gate
from agenttrust_core.gates.calibration import (
    apply_judge_calibration,
    default_judge_name,
    observe_records,
)
from agenttrust_core.gates.summary import render_summary
from agenttrust_core.judges.dataset import dataset_hash
from agenttrust_core.models.config import (
    CalibrationLabelsFile,
    GateFile,
    JudgeCalibration,
    ModelConfig,
    RubricFile,
)
from agenttrust_core.models.config.gate import ThresholdCondition
from agenttrust_core.models.domain import ConditionResult, JudgeCalibrationRecord
from agenttrust_core.models.enums import ConditionOutcome, GateResult
from agenttrust_core.models.ids import new_id

RUBRIC = "rubrics/refund_quality.yaml"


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
    assert "no calibration for judge default" in (condition.reason or "")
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
    record = _record(judge="default")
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
    store.write_judge_calibration(_record(judge="default", ci_low=0.4, kappa=0.5))
    gate = _score_gate()
    decision = check_gate(store, _project(gate), "production", manifest.run.id)
    assert decision.conditions[0].outcome is ConditionOutcome.WARN
    assert "below 0.6" in (decision.conditions[0].reason or "")
    assert decision.calibrations[0].state == "calibrated"


def test_a_stale_calibration_is_not_trusted(tmp_path: Path) -> None:
    manifest, records = make_run((TrialSpec("a", judge=0.95),))
    store = persist(tmp_path, (manifest, records))
    store.write_judge_calibration(
        _record(
            judge="default",
            rubric_hash="sha256:" + "ab" * 32,
            judge_model="haiku",
            dataset_hash="sha256:" + "cd" * 32,
        )
    )
    decision = check_gate(store, _project(_score_gate()), "production", manifest.run.id)
    assert "is stale" in (decision.conditions[0].reason or "")
    assert "the rubric changed" in (decision.conditions[0].reason or "")
    assert "the label dataset changed" in (decision.conditions[0].reason or "")
    assert decision.conditions[0].outcome is ConditionOutcome.WARN
    assert decision.calibrations[0].state == "stale"
    assert decision.calibrations[0].changed == ("rubric", "dataset")


def _fingerprint(
    rubric: RubricFile, labels: CalibrationLabelsFile
) -> tuple[LoadedProject, str, str]:
    digest = "sha256:" + "ab" * 32
    labels_path = "calibrations/rubrics/refund_quality/labels.yaml"
    project = _project(_score_gate()).model_copy(
        update={
            "rubrics": {RUBRIC: LoadedFile(path=RUBRIC, sha256=digest, model=rubric)},
            "calibrations": {
                labels_path: LoadedFile(path=labels_path, sha256=digest, model=labels)
            },
        }
    )
    return project, config_hash(HashKind.RUBRIC, rubric), dataset_hash(labels)


def _quality() -> tuple[RubricFile, CalibrationLabelsFile]:
    rubric = RubricFile.model_validate(
        {
            "version": 1,
            "rubric": "quality",
            "sees": ["output"],
            "criteria": [{"id": "answers", "question": "Does the reply answer?"}],
        }
    )
    labels = CalibrationLabelsFile.model_validate(
        {
            "version": 1,
            "rubric": RUBRIC,
            "threshold": 1,
            "examples": [
                {
                    "id": "one",
                    "passed": True,
                    "trial": {"output": {"outcome": "completed", "text": "yes"}},
                }
            ],
        }
    )
    return rubric, labels


def test_editing_the_rubric_makes_a_trusted_calibration_stale(tmp_path: Path) -> None:
    rubric, labels = _quality()
    project, rubric_hash, labels_hash = _fingerprint(rubric, labels)
    manifest, records = make_run((TrialSpec("a", judge=0.95),))
    store = persist(tmp_path, (manifest, records))
    store.write_judge_calibration(
        _record(
            judge="default",
            judge_model="haiku",
            rubric_hash=rubric_hash,
            dataset_hash=labels_hash,
        )
    )
    trusted = check_gate(store, project, "production", manifest.run.id)
    assert trusted.conditions[0].outcome is ConditionOutcome.PASS
    assert trusted.calibrations[0].state == "calibrated"
    edited = RubricFile.model_validate(
        {
            "version": 1,
            "rubric": "quality",
            "sees": ["output"],
            "criteria": [{"id": "answers", "question": "Does the reply name the amount?"}],
        }
    )
    changed = project.model_copy(
        update={"rubrics": {RUBRIC: project.rubrics[RUBRIC].model_copy(update={"model": edited})}}
    )
    stale = check_gate(store, changed, "production", manifest.run.id)
    assert stale.calibrations[0].state == "stale"
    assert stale.calibrations[0].changed == ("rubric",)
    assert "is stale: the rubric changed" in (stale.conditions[0].reason or "")
    assert stale.conditions[0].outcome is ConditionOutcome.WARN


def test_a_changed_model_or_a_second_dataset_makes_the_calibration_stale() -> None:
    rubric, labels = _quality()
    project, rubric_hash, labels_hash = _fingerprint(rubric, labels)
    record = _record(
        judge="default",
        judge_model="haiku",
        rubric_hash=rubric_hash,
        dataset_hash=labels_hash,
    )
    assert observe_records(project, (record,))[0].state == "calibrated"
    renamed = project.manifest.model_copy(
        update={"judges": {"default": ModelConfig(provider="anthropic", name="other")}}
    )
    other_model = project.model_copy(update={"manifest": renamed})
    renamed_record = observe_records(other_model, (record,))[0]
    assert renamed_record.state == "stale"
    assert renamed_record.changed == ("model",)
    extra = LoadedFile(
        path="calibrations/other/labels.yaml",
        sha256="sha256:" + "cd" * 32,
        model=labels,
    )
    split = project.model_copy(
        update={"calibrations": {**dict(project.calibrations), extra.path: extra}}
    )
    split_record = observe_records(split, (record,))[0]
    assert split_record.state == "stale"
    assert split_record.changed == ("dataset",)
    missing_judge = observe_records(project, (record.model_copy(update={"judge": "other"}),))[0]
    assert missing_judge.state == "stale"
    assert missing_judge.changed == ("model",)
    all_three = record.model_copy(
        update={
            "rubric_hash": "sha256:" + "11" * 32,
            "judge_model": "other",
            "dataset_hash": "sha256:" + "22" * 32,
        }
    )
    seen = observe_records(project, (all_three,))[0]
    assert seen.changed == ("rubric", "model", "dataset")
    assert "changed" not in seen.model_dump()


def test_the_default_judge_is_its_name_in_the_project() -> None:
    configured = {"default": ModelConfig(provider="anthropic", name="haiku")}
    assert default_judge_name(configured) == "default"
    assert default_judge_name({}) is None
    assert default_judge_name({"other": configured["default"]}) is None


def test_a_judge_score_with_no_data_stays_skipped(tmp_path: Path) -> None:
    manifest, records = make_run((TrialSpec("a"),))
    store = persist(tmp_path, (manifest, records))
    decision = check_gate(store, _project(_score_gate()), "production", manifest.run.id)
    assert decision.conditions[0].outcome is ConditionOutcome.SKIPPED
    assert decision.calibrations == ()


def _passed() -> ConditionResult:
    return ConditionResult(
        id="quality", observed=0.9, expected=">= 0.8", outcome=ConditionOutcome.PASS
    )


def _score_condition(rubric: str | None = RUBRIC) -> ThresholdCondition:
    return ThresholdCondition(id="quality", metric="judge_score", op=">=", value=0.8, rubric=rubric)


@pytest.mark.parametrize(
    ("rubric", "judge", "record", "reason"),
    [
        (None, "haiku", None, "judge_score names no rubric"),
        (RUBRIC, None, None, "the project names no default judge"),
        (
            RUBRIC,
            "haiku",
            {"state": "uncalibrated"},
            f"judge calibration for {RUBRIC} is uncalibrated",
        ),
        (RUBRIC, "haiku", {"ci_low": 0.0}, f"kappa lower bound 0 for {RUBRIC} is below"),
    ],
)
def test_each_untrusted_calibration_says_why(
    rubric: str | None, judge: str | None, record: dict[str, object] | None, reason: str
) -> None:
    records = () if record is None else (_record(**record),)
    result, _use = apply_judge_calibration(
        _passed(),
        _score_condition(rubric),
        judge=judge,
        policy=JudgeCalibration(),
        records=records,
    )
    assert result.outcome is ConditionOutcome.WARN
    assert reason in (result.reason or "")


def test_the_point_kappa_decides_when_the_lower_bound_is_not_used() -> None:
    policy = JudgeCalibration(use_ci_lower_bound=False, min_kappa=0.75)
    trusted, _use = apply_judge_calibration(
        _passed(), _score_condition(), judge="haiku", policy=policy, records=(_record(),)
    )
    assert trusted.outcome is ConditionOutcome.PASS
    low = _record(kappa=0.7, ci_low=0.6)
    untrusted, _use = apply_judge_calibration(
        _passed(), _score_condition(), judge="haiku", policy=policy, records=(low,)
    )
    assert untrusted.outcome is ConditionOutcome.WARN
    assert f"kappa 0.7 for {RUBRIC} is below 0.75" in (untrusted.reason or "")
    missing = _record(kappa=None, ci_low=None, ci_high=None)
    unknown, _use = apply_judge_calibration(
        _passed(), _score_condition(), judge="haiku", policy=policy, records=(missing,)
    )
    assert f"kappa none for {RUBRIC}" in (unknown.reason or "")
