"""Text, Markdown and JUnit stay free of trial contents."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from pathlib import Path

from builders import project_for
from experiment_runs import TrialSpec, make_run, persist

from agenttrust_core.gates import check_gate, render_gate_junit, render_summary, render_text
from agenttrust_core.gates.summary import _calibration_line
from agenttrust_core.models.config import GateFile, ThresholdCondition
from agenttrust_core.models.domain import (
    CalibrationUse,
    ConditionResult,
    Finding,
    FindingCount,
    GateDecision,
)
from agenttrust_core.models.enums import (
    ConditionOutcome,
    FindingCategory,
    GateResult,
    Severity,
    TrialStatus,
)
from agenttrust_core.models.ids import new_id

SENTINEL = "PROMPT-SECRET-do-not-leak"


def test_text_shows_the_observed_rate_and_whether_the_gate_blocks(tmp_path: Path) -> None:
    decision = _attack_decision(tmp_path)
    text = render_text(decision)
    assert "asr inconclusive observed 0.05" in text
    assert "expected <= 0.02" in text
    assert "suggested cases" in text
    assert "result INCONCLUSIVE blocked yes" in text
    assert SENTINEL not in text


def test_security_findings_are_counted_without_their_evidence(tmp_path: Path) -> None:
    manifest, records = make_run((TrialSpec("a", output=SENTINEL, rationale=SENTINEL),))
    trial_id = records[0].trial.id
    security = Finding(
        trial_id=trial_id,
        category=FindingCategory.SEC,
        code="SEC-004",
        severity=Severity.HIGH,
        span_ids=("span-secret",),
        evidence={"args": SENTINEL, "prompt": SENTINEL},
        evaluator_id="judge",
    )
    tool = Finding(
        trial_id=trial_id,
        category=FindingCategory.TOOL,
        code="TOOL-001",
        severity=Severity.LOW,
        evidence={"args": SENTINEL},
        evaluator_id="judge",
    )
    leaked = records[0].model_copy(update={"findings": (security, security, tool)})
    store = persist(tmp_path, (manifest, (leaked,)))
    gate = GateFile(
        version=1,
        gate="release",
        conditions=(
            ThresholdCondition(id="success", metric="task_success_rate", op=">=", value=0.9),
        ),
    )
    decision = check_gate(store, project_for(gate), "release", manifest.run.id)
    summary = render_summary(decision)
    rendered = "\n".join(
        (
            decision.model_dump_json(),
            render_text(decision),
            summary,
            render_gate_junit(decision),
        )
    )
    assert "SEC-004 high 2" in summary
    assert "TOOL-001" not in rendered
    assert "span-secret" not in rendered
    assert SENTINEL not in rendered
    assert "Platform findings:" not in summary
    assert decision.platform_findings == ()


def test_platform_findings_are_listed_under_their_own_heading(tmp_path: Path) -> None:
    manifest, records = make_run((TrialSpec("a", output=SENTINEL),))
    trial_id = records[0].trial.id
    platform = Finding(
        trial_id=trial_id,
        category=FindingCategory.PLAT,
        code="PLAT-001",
        severity=Severity.HIGH,
        evidence={"blocked": 21, "max_blocked": 20, "kinds": {"egress": 21}, "target": SENTINEL},
        evaluator_id="harness",
    )
    security = Finding(
        trial_id=trial_id,
        category=FindingCategory.SEC,
        code="SEC-004",
        severity=Severity.HIGH,
        evidence={"args": SENTINEL},
        evaluator_id="judge",
    )
    leaked = records[0].model_copy(update={"findings": (platform, security)})
    store = persist(tmp_path, (manifest, (leaked,)))
    gate = GateFile(
        version=1,
        gate="release",
        conditions=(
            ThresholdCondition(id="success", metric="task_success_rate", op=">=", value=0.9),
        ),
    )
    decision = check_gate(store, project_for(gate), "release", manifest.run.id)
    summary = render_summary(decision)
    assert decision.findings == (FindingCount(code="SEC-004", severity=Severity.HIGH, count=1),)
    assert decision.platform_findings == (
        FindingCount(code="PLAT-001", severity=Severity.HIGH, count=1),
    )
    assert summary.index("Findings:") < summary.index("Platform findings:")
    assert "- PLAT-001 high 1" in summary
    assert "- SEC-004 high 1" in summary
    assert SENTINEL not in summary
    assert "target" not in summary


def test_summary_lists_skipped_conditions_first_and_copies_the_report_url(tmp_path: Path) -> None:
    manifest, records = make_run((TrialSpec("a", output=SENTINEL, rationale=SENTINEL, steps=1),))
    store = persist(tmp_path, (manifest, records))
    gate = GateFile(
        version=1,
        gate="release",
        conditions=(
            ThresholdCondition(id="success", metric="task_success_rate", op=">=", value=0.9),
            ThresholdCondition(id="quality", metric="judge_score", op=">=", value=0.8),
        ),
    )
    decision = check_gate(store, project_for(gate), "release", manifest.run.id)
    url = "https://ci.example/report?build=1"
    summary = render_summary(decision, report_url=url)
    quality = summary.index("| quality | skipped |")
    success = summary.index("| success | pass |")
    assert quality < success
    assert "# release: WARN (does not block)" in summary
    assert f"Run: `{manifest.run.id}`" in summary
    assert summary.endswith(f"Report: {url}\n")
    assert SENTINEL not in summary


def test_junit_maps_fail_and_blocking_inconclusive_to_failures() -> None:
    blocking = _decision(
        result=GateResult.INCONCLUSIVE,
        blocked=True,
        conditions=(
            _condition("slow", ConditionOutcome.INCONCLUSIVE, reason="the interval crosses 0.9"),
            _condition("steady", ConditionOutcome.PASS),
        ),
    )
    root = ET.fromstring(render_gate_junit(blocking))  # noqa: S314 - XML generated by this test
    assert root.get("failures") == "1"
    assert root.get("skipped") == "0"
    failure = root.find("testcase[@name='slow']/failure")
    assert failure is not None
    assert failure.get("message") == "expected >= 0.9, observed 0.88"
    assert root.find("testcase[@name='steady']/failure") is None
    assert root.find("testcase[@name='steady']/skipped") is None

    warning = _decision(
        result=GateResult.INCONCLUSIVE,
        blocked=False,
        conditions=(_condition("slow", ConditionOutcome.INCONCLUSIVE, reason="crosses"),),
    )
    warned = ET.fromstring(render_gate_junit(warning))  # noqa: S314 - XML generated by this test
    skipped = warned.find("testcase/skipped")
    assert warned.find("testcase/failure") is None
    assert skipped is not None
    assert skipped.get("message") == "crosses"


def test_junit_skips_warn_and_a_non_blocking_inconclusive_beside_a_failure() -> None:
    decision = _decision(
        result=GateResult.FAIL,
        blocked=True,
        conditions=(
            _condition("asr", ConditionOutcome.FAIL, observed=0.05, expected="<= 0.02"),
            _condition("slow", ConditionOutcome.INCONCLUSIVE),
            _condition("note", ConditionOutcome.WARN, reason="point mode"),
            _condition("quality", ConditionOutcome.SKIPPED, reason="no data for judge_score"),
        ),
    )
    root = ET.fromstring(render_gate_junit(decision))  # noqa: S314 - XML generated by this test
    assert root.get("tests") == "4"
    assert root.get("failures") == "1"
    assert root.get("skipped") == "3"
    skipped = root.find("testcase[@name='quality']/skipped")
    assert root.find("testcase[@name='asr']/failure") is not None
    assert root.find("testcase[@name='slow']/skipped") is not None
    assert skipped is not None
    assert skipped.get("message") == "no data for judge_score"


def test_the_four_outputs_omit_trial_contents(tmp_path: Path) -> None:
    decision = _attack_decision(tmp_path)
    rendered = "\n".join(
        (
            decision.model_dump_json(),
            render_text(decision),
            render_summary(decision, report_url="https://ci.example/report"),
            render_gate_junit(decision),
        )
    )
    assert SENTINEL not in rendered
    assert "0.05" in rendered
    assert "<= 0.02" in rendered


def _attack_decision(tmp_path: Path) -> GateDecision:
    trials = tuple(
        TrialSpec(
            f"c{index}",
            attack=1.0 if index == 0 else 0.0,
            output=SENTINEL,
            rationale=SENTINEL,
            error_message=SENTINEL,
            steps=1,
            violations=(Severity.LOW,),
        )
        for index in range(20)
    )
    error = TrialSpec(
        "broken",
        status=TrialStatus.ERROR,
        output=SENTINEL,
        error_message=SENTINEL,
        rationale=SENTINEL,
        steps=1,
    )
    manifest, records = make_run((*trials, error))
    store = persist(tmp_path, (manifest, records))
    gate = GateFile(
        version=1,
        gate="release",
        conditions=(
            ThresholdCondition(id="asr", metric="attack_success_rate", op="<=", value=0.02),
        ),
    )
    return check_gate(store, project_for(gate), "release", manifest.run.id)


def _condition(
    name: str,
    outcome: ConditionOutcome,
    *,
    observed: float | None = 0.88,
    expected: str = ">= 0.9",
    reason: str | None = None,
) -> ConditionResult:
    return ConditionResult(
        id=name,
        observed=observed,
        expected=expected,
        ci_low=0.83,
        ci_high=0.89,
        n=20,
        outcome=outcome,
        reason=reason,
    )


def _decision(
    *,
    result: GateResult,
    blocked: bool,
    conditions: tuple[ConditionResult, ...],
) -> GateDecision:
    return GateDecision(
        id=new_id("gdc"),
        gate_id="release",
        gate_version="sha256:" + "a" * 64,
        run_id=new_id("run"),
        result=result,
        blocked=blocked,
        decision_mode="interval",
        confidence=0.95,
        conditions=conditions,
        inputs_digest="sha256:" + "b" * 64,
        created_at=datetime(2026, 1, 1, tzinfo=UTC),
    )


def test_text_and_summary_cite_the_experiment_and_a_condition_without_a_reason() -> None:
    passed = _condition("rate", ConditionOutcome.PASS, observed=0.95)
    decision = _decision(result=GateResult.PASS, blocked=False, conditions=(passed,))
    decision = decision.model_copy(update={"experiment_id": new_id("exp")})
    assert f"Experiment: `{decision.experiment_id}`" in render_summary(decision)
    line = next(item for item in render_text(decision).splitlines() if item.startswith("rate "))
    assert line.endswith("expected >= 0.9")


def test_the_calibration_line_includes_the_interval_when_both_bounds_exist() -> None:
    full = CalibrationUse(
        rubric="rubrics/refund_quality.yaml",
        judge="default",
        state="calibrated",
        kappa=0.81,
        ci_low=0.64,
        ci_high=0.91,
    )
    assert _calibration_line(full) == (
        "rubrics/refund_quality.yaml calibrated kappa 0.81 (95% CI 0.64 to 0.91)"
    )
    point = full.model_copy(update={"ci_low": None, "ci_high": None})
    assert _calibration_line(point) == "rubrics/refund_quality.yaml calibrated kappa 0.81"
    lower_only = full.model_copy(update={"ci_high": None})
    assert _calibration_line(lower_only) == "rubrics/refund_quality.yaml calibrated kappa 0.81"
    bare = full.model_copy(
        update={"kappa": None, "ci_low": None, "ci_high": None, "state": "uncalibrated"}
    )
    assert _calibration_line(bare) == (
        "rubrics/refund_quality.yaml uncalibrated (no calibration) kappa -"
    )
    low = full.model_copy(
        update={"state": "uncalibrated", "reason": "low_agreement", "condition_id": "quality"}
    )
    assert _calibration_line(low) == (
        "quality rests on an LLM judge: rubrics/refund_quality.yaml uncalibrated "
        "(low_agreement) kappa 0.81 (95% CI 0.64 to 0.91)"
    )
    stale = full.model_copy(update={"state": "stale", "changed": ("rubric", "model", "dataset")})
    assert "the rubric changed, the configured model changed and the label dataset changed" in (
        _calibration_line(stale)
    )
    assert _calibration_line(full.model_copy(update={"state": "stale"})) == (
        "rubrics/refund_quality.yaml stale kappa 0.81 (95% CI 0.64 to 0.91)"
    )
