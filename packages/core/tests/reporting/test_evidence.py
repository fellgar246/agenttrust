"""Evidence kind on scores, and the judge warnings a report shares with a gate."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from report_runs import StoredRun

from agenttrust_core.errors import CorruptRecordError
from agenttrust_core.evaluators import DEFAULT_EVALUATORS
from agenttrust_core.models.domain import (
    CalibrationUse,
    ExpectationFailure,
    ExpectationVerdict,
    JudgeCalibrationRecord,
    JudgeUsage,
    Score,
)
from agenttrust_core.models.domain.persistence import TrialRecord
from agenttrust_core.models.ids import new_id
from agenttrust_core.reporting import build_report, render_html, render_junit
from agenttrust_core.reporting.calibration_status import (
    CALIBRATIONS_UNREAD,
    STALENESS_UNCHECKED,
    _shown,
    calibration_limit,
    calibration_warning,
    changed_phrase,
)
from agenttrust_core.reporting.evidence import (
    EVIDENCE_BY_TYPE,
    _failure_name,
    _type_of,
    evaluated_verdicts,
    evidence_rollup,
    evidence_sentence,
    expectation_failures,
    kind_label,
    resolve_kind,
)
from agenttrust_core.reporting.judge_notes import judge_calibration_notes


def test_every_builtin_expectation_declares_the_kind_reports_recover() -> None:
    for evaluator in DEFAULT_EVALUATORS:
        assert EVIDENCE_BY_TYPE[evaluator.type] == evaluator.kind.value


def test_a_score_without_kind_still_loads() -> None:
    score = Score(
        trial_id=new_id("trl"),
        evaluator_id="agenttrust.evaluators.output_contains",
        evaluator_version="1",
        name="expectation.0",
        value=1,
        passed=True,
    )
    assert score.kind is None
    again = Score.model_validate(score.model_dump(exclude={"kind"}))
    assert again.kind is None
    old_use = CalibrationUse.model_validate(
        {"rubric": "rubrics/q.yaml", "judge": "default", "state": "calibrated"}
    )
    assert old_use.reason is None
    assert old_use.changed == ()
    assert old_use.condition_id is None
    assert resolve_kind(None, "output_contains") == "deterministic"
    assert resolve_kind("deterministic", None) == "deterministic"
    assert resolve_kind("trajectory", None) == "trajectory"
    assert resolve_kind("judge", "output_contains") == "judge"
    assert resolve_kind(None, "plugin.custom") is None
    assert resolve_kind(None, None) is None
    assert kind_label(None) == "unknown"
    assert kind_label("other") == "unknown"
    assert evidence_sentence(None, scope="trial") is None
    assert evidence_rollup(()) is None
    assert evidence_rollup(("deterministic", "trajectory")) == "objective"
    assert evidence_rollup(("judge",)) == "judge"
    assert evidence_rollup(("judge", "trajectory")) == "mixed"


def test_phrases_name_what_changed_and_why_a_judge_is_not_trusted() -> None:
    assert changed_phrase(()) == ""
    assert changed_phrase(("rubric", "nope")) == "the rubric changed"
    assert changed_phrase(("rubric",)) == "the rubric changed"
    assert changed_phrase(("rubric", "dataset")) == (
        "the rubric changed and the label dataset changed"
    )
    assert changed_phrase(("rubric", "model", "dataset")) == (
        "the rubric changed, the configured model changed and the label dataset changed"
    )
    missing = CalibrationUse(rubric="rubrics/q.yaml", judge="default", state="uncalibrated")
    assert calibration_warning(missing) == "no calibration for judge default on rubrics/q.yaml"
    assert calibration_limit(missing) == "no calibration for judge default on rubrics/q.yaml"
    low = missing.model_copy(
        update={
            "calibration_id": new_id("cal"),
            "reason": "low_agreement",
            "kappa": 0.4,
            "ci_low": 0.2,
            "ci_high": 0.5,
        }
    )
    assert calibration_warning(low) == (
        "judge calibration for rubrics/q.yaml is uncalibrated (low_agreement)"
    )
    assert "kappa 0.4 (95% CI 0.2 to 0.5)" in calibration_limit(low)
    bare = missing.model_copy(update={"calibration_id": new_id("cal")})
    assert calibration_warning(bare) == "judge calibration for rubrics/q.yaml is uncalibrated"
    stale = bare.model_copy(update={"state": "stale", "changed": ()})
    assert calibration_warning(stale) == "judge calibration for rubrics/q.yaml is stale"
    named = stale.model_copy(update={"changed": ("model",), "kappa": 0.8})
    assert calibration_warning(named) == (
        "judge calibration for rubrics/q.yaml is stale: the configured model changed"
    )
    assert calibration_limit(named).startswith(calibration_warning(named) or "")
    trusted = named.model_copy(update={"state": "calibrated", "changed": (), "reason": None})
    assert calibration_warning(trusted) is None
    assert calibration_limit(trusted).startswith("rubrics/q.yaml is calibrated, kappa 0.8")
    point = trusted.model_copy(update={"ci_low": None, "ci_high": None})
    assert calibration_limit(point) == "rubrics/q.yaml is calibrated, kappa 0.8"
    one_sided = trusted.model_copy(update={"ci_high": None})
    assert "95% CI" not in calibration_limit(one_sided)
    assert _shown(1.0) == "1"
    assert _shown(float("nan")) == "nan"
    assert _shown(float("inf")) == "inf"
    assert _shown(1e16) == "1e+16"


def test_a_score_with_no_evaluator_type_does_not_invent_one() -> None:
    score = Score(
        trial_id=new_id("trl"),
        evaluator_id="agenttrust.evaluators.",
        evaluator_version="1",
        name="expectation.0",
        value=1,
        passed=True,
    )
    assert _type_of(score) is None
    assert _type_of(score.model_copy(update={"evaluator_id": "custom.plugin"})) is None
    harness = score.model_copy(
        update={"evaluator_id": "agenttrust.harness", "name": "expectation."}
    )
    assert _failure_name(harness) is None
    assert _failure_name(score) is None


def _judged(record: TrialRecord) -> TrialRecord:
    score = Score(
        trial_id=record.trial.id,
        evaluator_id="agenttrust.evaluators.llm_judge",
        evaluator_version="1",
        name="expectation.4",
        value=1,
        passed=True,
        kind="judge",
        judge=JudgeUsage(
            judge="default",
            model="fake-judge",
            rubric="rubrics/refund_quality.yaml",
            rubric_hash="sha256:" + "ab" * 32,
        ),
    )
    cleared = tuple(item.model_copy(update={"kind": None}) for item in record.scores)
    skipped = score.model_copy(update={"name": "expectation.3", "passed": None, "judge": None})
    duplicate = score.model_copy(update={"passed": False, "value": 0})
    return record.model_copy(update={"scores": (*cleared, skipped, score, duplicate)})


def test_old_failure_scores_recover_kind_from_the_type(stored_run: StoredRun) -> None:
    record = _judged(next(stored_run.store.iter_trials(stored_run.manifest.run.id)))
    verdicts = evaluated_verdicts(record)
    judged = [item for item in verdicts if item.index == 4]
    assert len(judged) == 1
    assert judged[0].kind == "judge"
    assert judged[0].passed is True
    assert all(item.kind == "trajectory" for item in verdicts if item.type == "tool_called")
    failure = record.model_copy(
        update={
            "scores": (
                *record.scores,
                Score(
                    trial_id=record.trial.id,
                    evaluator_id="agenttrust.harness",
                    evaluator_version="0",
                    name="expectation.0.output_contains",
                    value=0,
                    passed=False,
                    rationale="missing",
                ),
            )
        }
    )
    (failed,) = [item for item in expectation_failures(failure) if item.type == "output_contains"]
    assert failed.kind == "deterministic"
    unknown = failure.model_copy(
        update={
            "scores": (
                *failure.scores,
                Score(
                    trial_id=record.trial.id,
                    evaluator_id="agenttrust.harness",
                    evaluator_version="0",
                    name="expectation.4.plugin_check",
                    value=0,
                    passed=False,
                ),
            )
        }
    )
    (plugin,) = [item for item in expectation_failures(unknown) if item.type == "plugin_check"]
    assert plugin.kind == "judge"


@pytest.mark.parametrize("error", [OSError("off"), CorruptRecordError("bad")])
def test_an_unreadable_calibration_store_does_not_fail_the_report(
    stored_run: StoredRun, monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    record = _judged(next(stored_run.store.iter_trials(stored_run.manifest.run.id)))

    def fail(limit: int = 50) -> list[object]:
        raise error

    monkeypatch.setattr(stored_run.store, "list_judge_calibrations", fail)
    uses, notes = judge_calibration_notes(stored_run.store, stored_run.project, (record,))
    assert uses == ()
    assert notes == (CALIBRATIONS_UNREAD,)


def test_a_report_without_the_project_does_not_derive_staleness(stored_run: StoredRun) -> None:
    record = _judged(next(stored_run.store.iter_trials(stored_run.manifest.run.id)))
    missing, missing_notes = judge_calibration_notes(
        stored_run.store, stored_run.project, (record,)
    )
    assert missing[0].calibration_id is None
    assert missing_notes == ("no calibration for judge default on rubrics/refund_quality.yaml",)
    stored_run.store.write_judge_calibration(_record())
    uses, notes = judge_calibration_notes(stored_run.store, None, (record,))
    assert notes[0] == STALENESS_UNCHECKED
    assert uses[0].state == "calibrated"
    assert "is stale" not in " ".join(notes)
    derived, derived_notes = judge_calibration_notes(
        stored_run.store, stored_run.project, (record,)
    )
    assert derived[0].state == "stale"
    assert any("is stale" in note for note in derived_notes)
    empty, quiet = judge_calibration_notes(stored_run.store, stored_run.project, ())
    assert empty == ()
    assert quiet == ()


def test_a_failed_verdict_and_an_unreadable_store_still_render(stored_run: StoredRun) -> None:
    report = build_report(stored_run.store, stored_run.manifest.run.id, project=stored_run.project)
    suite = report.suites[0]
    case = suite.cases[0]
    trial = case.trials[0]
    failed = ExpectationVerdict(index=0, type="output_contains", kind="deterministic", passed=False)
    unknown = ExpectationVerdict(index=1, type="unknown", kind=None, passed=True)
    reason = ExpectationFailure(
        index=0, type="output_contains", reason="missing the phrase", kind="deterministic"
    )
    trial = trial.model_copy(
        update={
            "verdicts": (failed, unknown),
            "failed_expectations": (reason,),
            "evidence": "objective",
        }
    )
    case = case.model_copy(update={"trials": (trial,), "evidence": "objective"})
    shown = report.model_copy(
        update={
            "suites": (suite.model_copy(update={"cases": (case,)}),),
            "warnings": (CALIBRATIONS_UNREAD,),
        }
    )
    html = render_html(shown).decode("utf-8")
    assert ">objective check<" in html
    assert ">unknown<" in html
    assert "missing the phrase" in html
    assert "This trial rests on objective checks." in html
    assert CALIBRATIONS_UNREAD in html
    xml = render_junit(shown).decode("utf-8")
    assert 'name="evidence" value="objective"' in xml
    assert 'name="expectation.1.evidence" value="unknown"' in xml
    unlabeled = trial.model_copy(update={"evidence": None, "verdicts": (unknown,)})
    only = shown.model_copy(
        update={
            "suites": (
                suite.model_copy(
                    update={"cases": (case.model_copy(update={"trials": (unlabeled,)}),)}
                ),
            )
        }
    )
    unlabeled_xml = render_junit(only).decode("utf-8")
    assert 'name="evidence"' not in unlabeled_xml
    assert 'value="unknown"' in unlabeled_xml


def _record() -> JudgeCalibrationRecord:
    return JudgeCalibrationRecord(
        id=new_id("cal"),
        rubric="rubrics/refund_quality.yaml",
        judge="default",
        state="calibrated",
        kappa=0.9,
        ci_low=0.8,
        ci_high=0.95,
        created_at=datetime(2026, 11, 1, tzinfo=UTC),
        rubric_hash="sha256:" + "ab" * 32,
        judge_model="fake-judge",
    )
