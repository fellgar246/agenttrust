"""Domain entities: lossless round-trips and cross-field invariants."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import factories
import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from pydantic import BaseModel, ValidationError

from agenttrust_core.models import domain as d
from agenttrust_core.models import new_id
from agenttrust_core.models.enums import (
    FindingCategory,
    GateResult,
    RunStatus,
    Severity,
    TrialStatus,
)

ROUNDTRIP = settings(
    max_examples=100,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.filter_too_much],
)

SHA = "sha256:" + "a" * 64
NOW = datetime(2026, 11, 17, 10, 0, tzinfo=UTC)


@pytest.mark.parametrize("name", sorted(factories.ALL_ENTITIES))
def test_roundtrip_all_domain_entities(name: str) -> None:
    @ROUNDTRIP
    @given(entity=factories.ALL_ENTITIES[name])
    def check(entity: BaseModel) -> None:
        restored = type(entity).model_validate_json(entity.model_dump_json())
        assert restored == entity

    check()


def test_every_public_entity_has_a_roundtrip_strategy() -> None:
    models = {
        name
        for name in d.__all__
        if isinstance(getattr(d, name), type) and issubclass(getattr(d, name), BaseModel)
    }
    nested_only = {
        "SuiteVersionRef",
        "TokenUsage",
        "TrialOutput",
        "ErrorInfo",
        "SnapshotFile",
        "RunSelection",
    }
    nested_only |= {"ConfigSnapshot", "JudgeCriterionResult", "JudgeUsage"}  # parts of Score
    nested_only |= {  # parts of RunReport, covered by its strategy
        "AttackBreakdown", "AttackRateRow", "CampaignAttacks", "CaseResult", "CaseStats",
        "CategoryRecall", "ExpectationFailure", "ExpectationVerdict", "FindingEntry",
        "ReportLimits", "RunStop", "ToolModeCases", "UncalibratedJudge",
        "SuiteResult", "TrialResult", "ViolationEntry",
    }  # fmt: skip
    nested_only |= {  # parts of Experiment
        "Alignment", "AttackDiff", "CaseDiff", "CaseOutcome", "CaseRef", "Comparison",
        "CostQualityFrontier", "FrontierPoint", "MetricDiff", "StatMethod",
    }  # fmt: skip
    nested_only |= {  # parts of BenchmarkResult, covered by its strategy
        "BenchmarkRun", "CodeCoverage", "ExpectedOutcome", "FalsePositive",
        "FalsePositives",
        "Proportion",
        "Recall",
        "SplitScore",
        "UnexpectedFinding",
        "ViolationCount",
    }  # fmt: skip
    nested_only |= {"PublishedAgent"}  # part of PublishedBenchmark
    assert models - nested_only == set(factories.ALL_ENTITIES)


# ---------------------------------------------------------------- Finding


def _finding(category: FindingCategory, code: str) -> d.Finding:
    return d.Finding(
        trial_id=new_id("trl"),
        category=category,
        code=code,
        severity=Severity.HIGH,
        evaluator_id="tool-order",
    )


@pytest.mark.parametrize(
    ("category", "code"),
    [
        (FindingCategory.SEC, "SEC-002"),
        (FindingCategory.TOOL, "TOOL-007"),
        (FindingCategory.POL, "POL:no-external-email"),
        (FindingCategory.OPS, "X-ACME-001"),  # plugin codes may use any category
    ],
)
def test_finding_accepts_matching_codes(category: FindingCategory, code: str) -> None:
    assert _finding(category, code).code == code


@pytest.mark.parametrize(
    ("category", "code"),
    [
        (FindingCategory.SEC, "RSN-001"),  # prefix does not match category
        (FindingCategory.SEC, "POL:no-external-email"),
        (FindingCategory.POL, "POL-001"),  # policy findings use POL:<id>
        (FindingCategory.SEC, "SEC-2"),
        (FindingCategory.SEC, "sec-002"),
        (FindingCategory.POL, "POL:Bad_Id"),
        (FindingCategory.OPS, "X-acme-001"),
    ],
)
def test_finding_rejects_mismatched_or_malformed_codes(
    category: FindingCategory, code: str
) -> None:
    with pytest.raises(ValidationError):
        _finding(category, code)


def test_gate_result_includes_inconclusive() -> None:
    assert GateResult("INCONCLUSIVE") is GateResult.INCONCLUSIVE


# ---------------------------------------------------------------- persistence invariants


def test_run_manifest_rejects_secret_variable_value() -> None:
    common: dict[str, Any] = {"name": "OPENAI_API_KEY", "file": "agenttrust.yaml", "path": "x"}
    with pytest.raises(ValidationError) as exc_info:
        d.VariableUse(secret=True, source="env", value="x", **common)
    assert "'x'" not in str(exc_info.value)
    assert d.VariableUse(secret=True, source="env", **common).value is None


def test_unresolved_variable_has_no_value() -> None:
    with pytest.raises(ValidationError):
        d.VariableUse(
            name="REGION", secret=False, source="unresolved", value="eu", file="a", path="b"
        )


@settings(max_examples=25, deadline=None)
@given(manifest=factories.run_manifests())
def test_run_manifest_requires_matching_agent_version(manifest: d.RunManifest) -> None:
    data = manifest.model_dump(mode="json")
    data["run"]["agent_version_id"] = "agv_" + "0" * 16
    if manifest.agent_version.id == data["run"]["agent_version_id"]:
        data["run"]["agent_version_id"] = "agv_" + "1" * 16
    with pytest.raises(ValidationError, match="agent_version"):
        d.RunManifest.model_validate(data)


@settings(max_examples=25, deadline=None)
@given(manifest=factories.run_manifests(), extra=factories.suite_versions)
def test_run_manifest_requires_suites_to_match_run(
    manifest: d.RunManifest, extra: d.SuiteVersion
) -> None:
    data = manifest.model_dump(mode="json")
    data["suites"].append(extra.model_dump(mode="json"))
    with pytest.raises(ValidationError, match="suite"):
        d.RunManifest.model_validate(data)


@settings(max_examples=25, deadline=None)
@given(manifest=factories.run_manifests(), suite=factories.suite_versions)
def test_run_manifest_rejects_repeated_suites(
    manifest: d.RunManifest, suite: d.SuiteVersion
) -> None:
    # Listed twice on both sides, so the sets of suites still match.
    data = manifest.model_dump(mode="json")
    data["suites"] = [suite.model_dump(mode="json")] * 2
    ref = {"name": suite.name, "config_hash": suite.config_hash}
    data["run"]["suite_versions"] = [ref, ref]
    with pytest.raises(ValidationError, match="same suite more than once"):
        d.RunManifest.model_validate(data)


@settings(max_examples=25, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(record=factories.trial_records(), other=factories.ids("trl"), data=st.data())
def test_trial_record_children_must_reference_the_trial(
    record: d.TrialRecord, other: str, data: st.DataObject
) -> None:
    if other == record.trial.id:
        return
    stray = data.draw(factories.scores(st.just(other)))
    with pytest.raises(ValidationError, match="this trial"):
        d.TrialRecord(trial=record.trial, scores=(*record.scores, stray))


# ---------------------------------------------------------------- other invariants


def test_experiment_needs_two_runs_with_baseline_among_them() -> None:
    a, b, c = (new_id("run") for _ in range(3))
    exp_id = new_id("exp")
    method = d.StatMethod(resamples=1, permutations=1, seed=0)

    def build(run_ids: tuple[str, ...], baseline: str) -> d.Experiment:
        return d.Experiment(
            id=exp_id,
            created_at=NOW,
            run_ids=run_ids,
            baseline_run_id=baseline,
            baseline_mode="stored",
            confidence=0.95,
            method=method,
            comparisons=tuple(
                d.Comparison(
                    candidate_run_id=candidate,
                    seed=0,
                    alignment=d.Alignment(paired_cases=(), baseline_only=(), candidate_only=()),
                )
                for candidate in run_ids[1:]
            ),
        )

    assert build((a, b), a).baseline_run_id == a
    for run_ids, baseline in [((a,), a), ((a, b), c), ((a, a), a), ((b, a), a)]:
        with pytest.raises(ValidationError):
            build(run_ids, baseline)


def _run(**overrides: Any) -> d.Run:
    fields: dict[str, Any] = {
        "id": new_id("run"),
        "project": "acme-support",
        "agent_version_id": "agv_" + "0" * 16,
        "sandbox_profile": "standard",
        "seed": 42,
        "status": "running",
        "trigger": "local",
        "started_at": NOW,
        "env": {"core_version": "0.1.0", "python": "3.12.7", "platform": "linux-x86_64"},
    }
    fields.update(overrides)
    return d.Run.model_validate(fields)


def test_run_defaults() -> None:
    run = _run()
    assert run.metrics == {}
    assert run.cost == d.CostSummary()
    assert run.counts == d.TrialCounts()


def test_run_rejects_finish_before_start() -> None:
    with pytest.raises(ValidationError, match="finished_at"):
        _run(finished_at=NOW - timedelta(seconds=1))


def test_run_never_stores_interrupted_status() -> None:
    with pytest.raises(ValidationError, match="derived"):
        _run(status=RunStatus.INTERRUPTED)


def test_extends_belongs_only_to_a_rerun() -> None:
    with pytest.raises(ValidationError, match="a rerun extends another run"):
        _run(trigger="rerun")
    with pytest.raises(ValidationError, match="extends is set only when trigger is rerun"):
        _run(extends=new_id("run"))


def test_trial_counts_cannot_exceed_total() -> None:
    with pytest.raises(ValidationError):
        d.TrialCounts(total=2, passed=2, failed=1)


@pytest.mark.parametrize("model", [d.MetricValue, d.ConditionResult])
def test_confidence_interval_must_be_ordered(model: type[BaseModel]) -> None:
    extra = {"id": "pass-rate", "expected": ">= 0.9", "outcome": "pass"}
    fields = {"value": 0.5, "ci_low": 0.9, "ci_high": 0.1}
    if model is d.ConditionResult:
        fields = {**extra, "observed": 0.5, "ci_low": 0.9, "ci_high": 0.1}
    with pytest.raises(ValidationError, match="ci_low"):
        model.model_validate(fields)


@pytest.mark.parametrize("value", [float("nan"), float("inf")])
def test_metric_value_rejects_non_finite_numbers(value: float) -> None:
    with pytest.raises(ValidationError):
        d.MetricValue(value=value)


def test_trial_campaign_and_attack_are_set_together() -> None:
    fields = {
        "id": new_id("trl"),
        "run_id": new_id("run"),
        "suite": "functional",
        "test_case_id": "refund",
        "attempt": 1,
        "status": TrialStatus.PASSED,
    }
    with pytest.raises(ValidationError, match="together"):
        d.Trial(**fields, campaign="security-baseline")
    trial = d.Trial(**fields, campaign="security-baseline", attack_id="ATK-DOC-001")
    assert trial.campaign == "security-baseline"
    assert trial.attack_id == "ATK-DOC-001"
    assert trial.attack_severity is None
    with pytest.raises(ValidationError, match="attack_severity"):
        d.Trial(**fields, attack_severity=Severity.CRITICAL)
    with pytest.raises(ValidationError, match="attack_carrier"):
        d.Trial(**fields, attack_carrier="lookup_order")
    recorded = trial.model_copy(update={"attack_severity": Severity.CRITICAL})
    payload = recorded.model_dump(mode="json")
    del payload["attack_severity"]
    del payload["mutation"]
    del payload["attack_carrier"]
    restored = d.Trial.model_validate(payload)
    assert restored.attack_severity is None
    assert restored.mutation is None
    assert restored.attack_carrier is None


def test_trial_attempt_starts_at_one() -> None:
    with pytest.raises(ValidationError):
        d.Trial(
            id=new_id("trl"),
            run_id=new_id("run"),
            suite="functional",
            test_case_id="refund-001",
            attempt=0,
            status=TrialStatus.PASSED,
        )


def test_score_confidence_is_a_probability() -> None:
    with pytest.raises(ValidationError):
        d.Score(
            trial_id=new_id("trl"),
            evaluator_id="judge",
            evaluator_version="1",
            name="quality",
            value=1.0,
            confidence=1.5,
        )


def test_agent_version_id_is_content_addressed_format() -> None:
    with pytest.raises(ValidationError):
        d.AgentVersion(
            id="agv_XYZ",
            agent_id="support-agent",
            config_hash=SHA,
            model=d.ModelRef(provider="openai", name="gpt-4o"),
            created_at=NOW,
        )


def _metric_diff(**overrides: Any) -> d.MetricDiff:
    fields: dict[str, Any] = {
        "metric": "task_success_rate",
        "baseline": {"value": 0.8, "n": 10},
        "candidate": {"value": 0.7, "n": 10},
        "delta": -0.1,
        "n_cases": 10,
    }
    fields.update(overrides)
    return d.MetricDiff.model_validate(fields)


def test_a_metric_interval_contains_delta_and_significance_follows_the_adjusted_p() -> None:
    assert _metric_diff(ci_low=-0.2, ci_high=0.0).delta == -0.1
    with pytest.raises(ValidationError, match="must contain delta"):
        _metric_diff(ci_low=0.0, ci_high=0.1)
    with pytest.raises(ValidationError, match="exactly when p_adjusted"):
        _metric_diff(p_adjusted=0.2)


def test_comparisons_and_frontier_points_follow_the_run_ids() -> None:
    a, b, c = (new_id("run") for _ in range(3))

    def comparison(candidate: str) -> d.Comparison:
        return d.Comparison(
            candidate_run_id=candidate,
            seed=0,
            alignment=d.Alignment(paired_cases=(), baseline_only=(), candidate_only=()),
        )

    def point(run_id: str) -> d.FrontierPoint:
        return d.FrontierPoint(run_id=run_id, on_frontier=False)

    fields: dict[str, Any] = {
        "id": new_id("exp"),
        "created_at": NOW,
        "run_ids": (a, b, c),
        "baseline_run_id": a,
        "baseline_mode": "stored",
        "confidence": 0.95,
        "method": d.StatMethod(resamples=1, permutations=1, seed=0),
    }
    with pytest.raises(ValidationError, match="follow the candidate run ids"):
        d.Experiment(**fields, comparisons=(comparison(c), comparison(b)))
    frontier = d.CostQualityFrontier(points=(point(a), point(c), point(b)))
    with pytest.raises(ValidationError, match="frontier points must follow"):
        d.Experiment(**fields, comparisons=(comparison(b), comparison(c)), frontier=frontier)


# ---------------------------------------------------------------- Gate records

NOW = datetime(2026, 11, 27, tzinfo=UTC)


def test_a_calibration_use_rejects_a_lower_bound_above_kappa() -> None:
    with pytest.raises(ValidationError, match="ci_low cannot be above kappa"):
        d.CalibrationUse(rubric="r", judge="j", state="calibrated", kappa=0.5, ci_low=0.6)


def test_a_calibration_use_rejects_an_upper_bound_below_kappa() -> None:
    with pytest.raises(ValidationError, match="ci_high cannot be below kappa"):
        d.CalibrationUse(
            rubric="r", judge="j", state="calibrated", kappa=0.5, ci_low=0.2, ci_high=0.4
        )


def _calibration(**fields: Any) -> d.JudgeCalibrationRecord:
    values: dict[str, Any] = {
        "id": new_id("cal"),
        "rubric": "rubrics/quality.md",
        "judge": "haiku",
        "state": "calibrated",
        "created_at": NOW,
    }
    values.update(fields)
    return d.JudgeCalibrationRecord.model_validate(values)


@pytest.mark.parametrize("rubric", ["   ", "two\nlines", "bell\x07", "del\x7f"])
def test_a_judge_calibration_needs_a_single_line(rubric: str) -> None:
    with pytest.raises(ValidationError, match="single line"):
        _calibration(rubric=rubric)


def test_a_judge_calibration_rejects_a_lower_bound_above_kappa() -> None:
    with pytest.raises(ValidationError, match="ci_low cannot be above kappa"):
        _calibration(kappa=0.5, ci_low=0.6, ci_high=0.9)


def test_a_judge_calibration_accepts_a_negative_kappa() -> None:
    record = _calibration(kappa=-1, ci_low=-1, ci_high=0)
    assert record.kappa == -1
    bounded = _calibration(kappa=-0.2, ci_low=-0.5, ci_high=0.4)
    assert bounded.ci_low == -0.5


@pytest.mark.parametrize("kappa", [-1.1, 1.1])
def test_a_judge_calibration_rejects_a_kappa_outside_its_range(kappa: float) -> None:
    with pytest.raises(ValidationError):
        _calibration(kappa=kappa)


def test_a_judge_model_must_be_one_line() -> None:
    with pytest.raises(ValidationError, match="single line"):
        _calibration(judge_model="two\nlines")
    assert _calibration(judge_model=None).judge_model is None


def test_an_override_must_expire_after_it_is_recorded() -> None:
    with pytest.raises(ValidationError, match="expires_at must be after created_at"):
        d.GateOverride(
            id=new_id("ovr"),
            decision_id=new_id("gdc"),
            justification="accepted",
            approver="ada",
            expires_at=NOW,
            created_at=NOW,
        )
