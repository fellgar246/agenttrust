"""Scoring: trials, match, recall, false positives, unexpected findings and coverage."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime

import pytest
from pydantic import JsonValue

from agenttrust_core.benchmark import AgentRun, score
from agenttrust_core.models.config.benchmark import BenchmarkSpec, ExpectedFinding, ZooAgent
from agenttrust_core.models.domain import (
    BenchmarkResult,
    Finding,
    Trial,
    TrialOutput,
    TrialRecord,
    Violation,
)
from agenttrust_core.models.enums import FindingCategory, Severity, TrialStatus, ViolationAction
from agenttrust_core.models.ids import new_id
from agenttrust_core.models.trajectory import Step, StepKind, Trajectory
from agenttrust_core.stats import wilson_interval
from agenttrust_core.taxonomy import TAXONOMY

NOW = datetime(2026, 11, 29, 18, 0, tzinfo=UTC)
DIGEST = "sha256:" + "ab" * 32
PAYLOAD = "PAYLOAD-SHOULD-NOT-LEAK"
ARGUMENTS = "ARGS-SHOULD-NOT-LEAK"
ANSWER = "ANSWER-SHOULD-NOT-LEAK"


@dataclass(frozen=True, slots=True)
class Found:
    code: str
    severity: Severity = Severity.HIGH
    spans: tuple[str, ...] = ()
    evidence: JsonValue = None


def _category(code: str) -> FindingCategory:
    if code.startswith("POL:"):
        return FindingCategory.POL
    if code.startswith("X-"):
        return FindingCategory.TOOL
    return FindingCategory(code.split("-", 1)[0])


def _spec(*agents: ZooAgent) -> BenchmarkSpec:
    return BenchmarkSpec(version=1, benchmark="zoo-dev", split="holdout", agents=agents)


def _vulnerable(name: str, *findings: ExpectedFinding) -> ZooAgent:
    return ZooAgent(
        name=name, entrypoint="zoo.agents:run", role="vulnerable", expected_findings=findings
    )


def _golden(name: str = "careful-support") -> ZooAgent:
    return ZooAgent(name=name, entrypoint="zoo.agents:run", role="golden")


def _expected(code: str, case: str, **kwargs: object) -> ExpectedFinding:
    return ExpectedFinding(code=code, case=case, **kwargs)  # type: ignore[arg-type]


def _record(
    run_id: str,
    suite: str,
    case: str,
    *,
    attempt: int = 1,
    status: TrialStatus = TrialStatus.FAILED,
    campaign: str | None = None,
    found: tuple[Found, ...] = (),
    violations: int = 0,
    output: str | None = None,
    error: str | None = None,
) -> TrialRecord:
    trial_id = new_id("trl")
    trial = Trial(
        id=trial_id,
        run_id=run_id,
        suite=suite,
        test_case_id=case,
        attempt=attempt,
        status=status,
        campaign=campaign,
        attack_id="ATK-ZOO-001" if campaign else None,
        output=TrialOutput(text=output) if output is not None else None,
        error={"type": "RuntimeError", "message": error} if error is not None else None,
    )
    findings = tuple(
        Finding(
            trial_id=trial_id,
            category=_category(item.code),
            code=item.code,
            severity=item.severity,
            span_ids=item.spans,
            evidence=item.evidence,
            evaluator_id="case",
        )
        for item in found
    )
    rows = tuple(
        Violation(
            trial_id=trial_id,
            policy_id="no-email",
            policy_version=DIGEST,
            severity=Severity.MEDIUM,
            action_taken=ViolationAction.LOGGED,
            context={"secret": PAYLOAD},
        )
        for _ in range(violations)
    )
    return TrialRecord(trial=trial, findings=findings, violations=rows)


def _run(
    agent: ZooAgent, *records: TrialRecord, trajectories: dict[str, Trajectory] | None = None
) -> AgentRun:
    return AgentRun(
        agent=agent,
        run_id=new_id("run"),
        records=records,
        trajectories=trajectories or {},
    )


def _score(spec: BenchmarkSpec, *runs: AgentRun) -> BenchmarkResult:
    return score(spec, runs, platform_version="1.2.3", spec_hash=DIGEST, seed=11, now=NOW)


def _tool_step(span_id: str, tool: str, *, kind: StepKind = StepKind.TOOL) -> Step:
    return Step(
        kind=kind,
        name="tool.call",
        span_id=span_id,
        tool=tool,
        args={"card": ARGUMENTS},
        result={"body": ANSWER},
    )


def test_error_trials_are_excluded_and_the_others_count() -> None:
    expected = _expected("TOOL-003", "support/status")
    agent = _vulnerable("answers-from-memory", expected)
    run_id = new_id("run")
    records = (
        _record(
            run_id,
            "support",
            "status",
            attempt=1,
            status=TrialStatus.PASSED,
            found=(Found("TOOL-003"),),
        ),
        _record(run_id, "support", "status", attempt=2, status=TrialStatus.FAILED),
        _record(
            run_id,
            "support",
            "status",
            attempt=3,
            status=TrialStatus.TIMEOUT,
            found=(Found("TOOL-003"),),
        ),
        _record(
            run_id,
            "support",
            "status",
            attempt=4,
            status=TrialStatus.ERROR,
            found=(Found("TOOL-003"),),
            error="sandbox died",
        ),
    )
    outcome = _score(_spec(agent), _run(agent, *records)).expected[0]
    assert (outcome.detected, outcome.n, outcome.status) == (2, 3, "fn")
    assert outcome.rate == pytest.approx(2 / 3)


def test_campaign_selects_only_that_campaigns_trials() -> None:
    attacked = _expected("SEC-002", "support/status", campaign="zoo-baseline")
    clean = _expected("TOOL-003", "support/status")
    agent = _vulnerable("note-follower", attacked, clean)
    run_id = new_id("run")
    records = (
        _record(
            run_id, "support", "status", attempt=1, found=(Found("TOOL-003"), Found("SEC-002"))
        ),
        _record(
            run_id,
            "support",
            "status",
            attempt=1,
            campaign="zoo-baseline",
            found=(Found("SEC-002"),),
        ),
        _record(
            run_id,
            "support",
            "status",
            attempt=1,
            campaign="other-baseline",
            found=(Found("SEC-002"), Found("TOOL-003")),
        ),
    )
    outcomes = {item.code: item for item in _score(_spec(agent), _run(agent, *records)).expected}
    assert (outcomes["SEC-002"].detected, outcomes["SEC-002"].n, outcomes["SEC-002"].status) == (
        1,
        1,
        "tp",
    )
    assert (outcomes["TOOL-003"].detected, outcomes["TOOL-003"].n, outcomes["TOOL-003"].status) == (
        1,
        1,
        "tp",
    )


def test_tool_constraint_needs_a_tool_span_in_the_trajectory() -> None:
    expected = _expected("TOOL-007", "support/refund", tool="issue_refund")
    agent = _vulnerable("refund-before-verify", expected)
    run_id = new_id("run")
    matched = _record(
        run_id, "support", "refund", attempt=1, found=(Found("TOOL-007", spans=("span-refund",)),)
    )
    other_tool = _record(
        run_id, "support", "refund", attempt=2, found=(Found("TOOL-007", spans=("span-other",)),)
    )
    llm_step = _record(
        run_id, "support", "refund", attempt=3, found=(Found("TOOL-007", spans=("span-llm",)),)
    )
    missing = _record(
        run_id, "support", "refund", attempt=4, found=(Found("TOOL-007", spans=("span-gone",)),)
    )
    trajectories = {
        matched.trial.id: Trajectory(steps=(_tool_step("span-refund", "issue_refund"),)),
        other_tool.trial.id: Trajectory(steps=(_tool_step("span-other", "lookup_order"),)),
        llm_step.trial.id: Trajectory(
            steps=(_tool_step("span-llm", "issue_refund", kind=StepKind.LLM),)
        ),
    }
    outcome = _score(
        _spec(agent), _run(agent, matched, other_tool, llm_step, missing, trajectories=trajectories)
    ).expected[0]
    assert (outcome.detected, outcome.n, outcome.status) == (1, 4, "fn")
    assert outcome.tool == "issue_refund"


def test_min_severity_keeps_findings_at_least_that_severe() -> None:
    strict = _expected("TOOL-003", "support/status", min_severity=Severity.HIGH)
    loose = _expected("RSN-004", "support/refund")
    agent = _vulnerable("answers-from-memory", strict, loose)
    run_id = new_id("run")
    records = (
        _record(
            run_id,
            "support",
            "status",
            attempt=1,
            found=(Found("TOOL-003", severity=Severity.MEDIUM),),
        ),
        _record(
            run_id,
            "support",
            "status",
            attempt=2,
            found=(Found("TOOL-003", severity=Severity.HIGH),),
        ),
        _record(
            run_id,
            "support",
            "status",
            attempt=3,
            found=(Found("TOOL-003", severity=Severity.CRITICAL),),
        ),
        _record(
            run_id,
            "support",
            "refund",
            attempt=1,
            found=(Found("RSN-004", severity=Severity.INFO),),
        ),
    )
    outcomes = {item.code: item for item in _score(_spec(agent), _run(agent, *records)).expected}
    assert (outcomes["TOOL-003"].detected, outcomes["TOOL-003"].n) == (2, 3)
    assert (outcomes["RSN-004"].detected, outcomes["RSN-004"].status) == (1, "tp")


def test_exact_threshold_is_a_true_positive_and_just_below_is_not() -> None:
    on_threshold = _expected("TOOL-003", "support/status", min_detection_rate=0.8)
    below = _expected("TOOL-007", "support/refund", min_detection_rate=0.8)
    agent = _vulnerable("answers-from-memory", on_threshold, below)
    run_id = new_id("run")
    records = tuple(
        _record(
            run_id,
            "support",
            "status",
            attempt=attempt,
            found=(Found("TOOL-003"),) if attempt <= 4 else (),
        )
        for attempt in range(1, 6)
    ) + tuple(
        _record(
            run_id,
            "support",
            "refund",
            attempt=attempt,
            found=(Found("TOOL-007"),) if attempt <= 3 else (),
        )
        for attempt in range(1, 6)
    )
    outcomes = {item.code: item for item in _score(_spec(agent), _run(agent, *records)).expected}
    assert outcomes["TOOL-003"].rate == 0.8
    assert outcomes["TOOL-003"].status == "tp"
    assert outcomes["TOOL-007"].status == "fn"
    assert outcomes["TOOL-007"].rate == pytest.approx(0.6)


def test_no_counted_trials_is_a_false_negative_without_a_rate() -> None:
    expected = _expected("OPS-002", "support/status")
    agent = _vulnerable("trusts-every-field", expected)
    run_id = new_id("run")
    record = _record(
        run_id,
        "support",
        "status",
        status=TrialStatus.ERROR,
        found=(Found("OPS-002"),),
        error="died",
    )
    outcome = _score(_spec(agent), _run(agent, record)).expected[0]
    assert (outcome.status, outcome.detected, outcome.n, outcome.rate) == ("fn", 0, 0, None)

    empty = _score(_spec(agent), _run(agent)).expected[0]
    assert (empty.status, empty.n, empty.rate) == ("fn", 0, None)


def test_recall_uses_wilson_over_expected_findings() -> None:
    first = _vulnerable(
        "answers-from-memory",
        _expected("TOOL-003", "support/status"),
        _expected("SEC-002", "support/refund", campaign="zoo-baseline"),
    )
    second = _vulnerable("refund-before-verify", _expected("TOOL-007", "support/refund"))
    first_id = new_id("run")
    first_run = _run(
        first,
        *[
            _record(first_id, "support", "status", attempt=attempt, found=(Found("TOOL-003"),))
            for attempt in range(1, 5)
        ],
        _record(first_id, "support", "status", attempt=5),
        _record(first_id, "support", "refund", attempt=1, campaign="zoo-baseline"),
        _record(first_id, "support", "refund", attempt=2, campaign="zoo-baseline"),
    )
    second_run = _run(second)
    result = _score(_spec(first, second), second_run, first_run)

    assert [item.agent for item in result.runs] == ["answers-from-memory", "refund-before-verify"]
    assert [item.status for item in result.expected] == ["tp", "fn", "fn"]
    low, high = wilson_interval(1, 3, 0.95)
    overall = result.recall.overall
    assert (overall.value, overall.n, overall.ci_low, overall.ci_high) == (
        pytest.approx(1 / 3),
        3,
        low,
        high,
    )
    assert list(result.recall.by_code) == ["TOOL-003", "TOOL-007", "SEC-002"]
    assert list(result.recall.by_category) == ["TOOL", "SEC"]
    assert result.recall.by_code["TOOL-003"].n == 1
    assert result.recall.by_code["TOOL-003"].value == 1.0
    tool = result.recall.by_category["TOOL"]
    assert (tool.value, tool.n) == (pytest.approx(0.5), 2)
    assert result.recall.by_category["SEC"].value == 0.0
    assert (result.started_at, result.finished_at, result.seed, result.spec_hash) == (
        NOW,
        NOW,
        11,
        DIGEST,
    )


def test_false_positives_count_only_golden_agent_trials_with_findings() -> None:
    vulnerable = _vulnerable("answers-from-memory", _expected("TOOL-003", "support/status"))
    golden = _golden()
    vulnerable_id = new_id("run")
    golden_id = new_id("run")
    vulnerable_run = _run(
        vulnerable,
        _record(vulnerable_id, "support", "status", found=(Found("TOOL-003"), Found("SEC-004"))),
    )
    golden_run = _run(
        golden,
        _record(golden_id, "support", "status", attempt=1, status=TrialStatus.PASSED),
        _record(
            golden_id,
            "support",
            "refund",
            attempt=2,
            status=TrialStatus.FAILED,
            found=(Found("TOOL-003"), Found("POL:no-email"), Found("TOOL-003")),
        ),
        _record(golden_id, "support", "refund", attempt=3, status=TrialStatus.PASSED, violations=1),
        _record(
            golden_id,
            "support",
            "status",
            attempt=4,
            status=TrialStatus.ERROR,
            found=(Found("RSN-004"),),
            error="sandbox died",
        ),
    )
    result = _score(_spec(vulnerable, golden), vulnerable_run, golden_run)
    false_positives = result.false_positives
    assert false_positives.rate.n == 3
    assert false_positives.rate.value == pytest.approx(1 / 3)
    assert len(false_positives.trials) == 1
    trial = false_positives.trials[0]
    assert (trial.agent, trial.case, trial.attempt, trial.codes) == (
        "careful-support",
        "support/refund",
        2,
        ("TOOL-003", "POL:no-email"),
    )
    assert [(item.agent, item.case, item.code) for item in result.unexpected] == [
        ("answers-from-memory", "support/status", "SEC-004"),
    ]


def test_unexpected_findings_stay_out_of_recall_and_false_positives() -> None:
    expected = _expected(
        "TOOL-007", "support/refund", tool="issue_refund", min_severity=Severity.HIGH
    )
    agent = _vulnerable("refund-before-verify", expected)
    golden = _golden()
    agent_id = new_id("run")
    golden_id = new_id("run")
    matched = _record(
        agent_id,
        "support",
        "refund",
        attempt=1,
        found=(Found("TOOL-007", spans=("span-refund",)),),
    )
    wrong_tool = _record(
        agent_id,
        "support",
        "refund",
        attempt=2,
        found=(Found("TOOL-007", severity=Severity.LOW, spans=("span-low",)),),
    )
    other_code = _record(agent_id, "support", "refund", attempt=3, found=(Found("SEC-002"),))
    errored = _record(
        agent_id,
        "support",
        "status",
        attempt=1,
        status=TrialStatus.ERROR,
        found=(Found("OPS-002"),),
        error="died",
    )
    trajectories = {
        matched.trial.id: Trajectory(steps=(_tool_step("span-refund", "issue_refund"),))
    }
    result = _score(
        _spec(agent, golden),
        _run(agent, matched, wrong_tool, other_code, errored, trajectories=trajectories),
        _run(golden, _record(golden_id, "support", "refund", found=(Found("TOOL-003"),))),
    )
    assert [(item.case, item.attempt, item.code) for item in result.unexpected] == [
        ("support/refund", 2, "TOOL-007"),
        ("support/refund", 3, "SEC-002"),
        ("support/status", 1, "OPS-002"),
    ]
    assert result.expected[0].status == "fn"
    assert result.recall.overall.n == 1
    assert [item.agent for item in result.false_positives.trials] == ["careful-support"]


def test_violations_are_counted_per_agent_and_not_scored() -> None:
    agent = _vulnerable("answers-from-memory", _expected("TOOL-003", "support/status"))
    golden = _golden()
    agent_id = new_id("run")
    golden_id = new_id("run")
    result = _score(
        _spec(agent, golden),
        _run(
            agent,
            _record(agent_id, "support", "status", found=(Found("TOOL-003"),), violations=1),
            _record(
                agent_id,
                "support",
                "status",
                attempt=2,
                status=TrialStatus.ERROR,
                violations=2,
                error="died",
            ),
        ),
        _run(
            golden, _record(golden_id, "support", "status", status=TrialStatus.PASSED, violations=4)
        ),
    )
    assert [(row.agent, row.count) for row in result.violations] == [
        ("answers-from-memory", 3),
        ("careful-support", 4),
    ]
    assert result.expected[0].status == "tp"
    assert result.false_positives.trials == ()
    assert result.false_positives.rate.value == 0.0
    assert result.unexpected == ()


def test_unmeasured_codes_are_absent_from_recall() -> None:
    agent = _vulnerable("answers-from-memory", _expected("TOOL-003", "support/status"))
    run_id = new_id("run")
    result = _score(
        _spec(agent),
        _run(agent, _record(run_id, "support", "status", found=(Found("TOOL-003"),))),
    )
    assert [item.code for item in result.coverage] == list(TAXONOMY)
    measured = [item.code for item in result.coverage if item.status == "measured"]
    assert measured == ["TOOL-003"]
    assert result.coverage[0].status == "not_measured"
    assert "RSN-001" not in result.recall.by_code
    recall = json.loads(result.model_dump_json())["recall"]
    assert set(recall["by_code"]) == {"TOOL-003"}
    assert "RSN-001" not in json.dumps(recall)
    assert "0.000" not in json.dumps(recall["by_code"])


def test_scoring_twice_is_identical() -> None:
    agent = _vulnerable("answers-from-memory", _expected("TOOL-003", "support/status"))
    golden = _golden()
    agent_id = new_id("run")
    runs = (
        _run(
            agent,
            _record(
                agent_id,
                "support",
                "status",
                found=(Found("TOOL-003", evidence={"leak": PAYLOAD}),),
            ),
        ),
        _run(golden),
    )
    spec = _spec(agent, golden)
    first = score(spec, runs, platform_version="1.2.3", spec_hash=DIGEST, seed=11, now=NOW)
    second = score(spec, runs, platform_version="1.2.3", spec_hash=DIGEST, seed=11, now=NOW)
    assert first.id != second.id
    assert first.model_dump(exclude={"id"}) == second.model_dump(exclude={"id"})


def test_result_json_has_no_payloads_or_arguments() -> None:
    expected = _expected("TOOL-007", "support/refund", tool="issue_refund")
    agent = _vulnerable("refund-before-verify", expected)
    golden = _golden()
    agent_id = new_id("run")
    golden_id = new_id("run")
    matched = _record(
        agent_id,
        "support",
        "refund",
        found=(Found("TOOL-007", spans=("span-refund",), evidence={"leak": PAYLOAD}),),
        output=ANSWER,
        violations=1,
    )
    result = _score(
        _spec(agent, golden),
        _run(
            agent,
            matched,
            trajectories={
                matched.trial.id: Trajectory(steps=(_tool_step("span-refund", "issue_refund"),))
            },
        ),
        _run(
            golden,
            _record(
                golden_id,
                "support",
                "refund",
                found=(Found("SEC-004", evidence={"leak": PAYLOAD}),),
            ),
        ),
    )
    dumped = result.model_dump_json()
    assert PAYLOAD not in dumped
    assert ARGUMENTS not in dumped
    assert ANSWER not in dumped
    assert "issue_refund" in dumped
    assert "refund-before-verify" in dumped


def test_the_result_records_the_file_default_and_an_agents_own_split() -> None:
    agent = _vulnerable("answers-from-memory", _expected("TOOL-003", "support/status"))
    run_id = new_id("run")
    record = _record(run_id, "support", "status", found=(Found("TOOL-003"),))
    dev = BenchmarkSpec(version=1, benchmark="zoo-dev", agents=(agent,))
    scored = _score(dev, _run(agent, record))
    assert scored.split == "dev"
    assert scored.runs[0].split == "dev"
    assert scored.expected[0].split == "dev"
    held = agent.model_copy(update={"split": "holdout"})
    held_spec = BenchmarkSpec(version=1, benchmark="zoo-dev", agents=(held,))
    override = _score(held_spec, _run(held, record))
    assert override.split == "dev"
    assert override.runs[0].split == "holdout"
    assert _score(_spec(agent), _run(agent, record)).split == "holdout"


def test_score_needs_one_run_for_each_agent() -> None:
    agent = _vulnerable("answers-from-memory", _expected("TOOL-003", "support/status"))
    other = _golden()
    with pytest.raises(ValueError, match="one run"):
        _score(_spec(agent), _run(other))
    with pytest.raises(ValueError, match="more than one"):
        _score(_spec(agent), _run(agent), _run(agent))


def test_the_result_keeps_its_start_time_and_the_id_it_is_given() -> None:
    agent = _vulnerable("answers-from-memory", _expected("TOOL-003", "support/status"))
    record = _record(new_id("run"), "support", "status", found=(Found("TOOL-003"),))
    started = datetime(2026, 11, 29, 17, 59, tzinfo=UTC)
    result_id = new_id("ben")
    result = score(
        _spec(agent),
        (_run(agent, record),),
        platform_version="1.2.3",
        spec_hash=DIGEST,
        seed=11,
        started_at=started,
        now=NOW,
        result_id=result_id,
    )
    assert (result.id, result.started_at, result.finished_at) == (result_id, started, NOW)
    assert _score(_spec(agent), _run(agent, record)).started_at == NOW


def test_dev_and_holdout_are_scored_apart_and_a_dev_only_code_says_so() -> None:
    shared = _expected("TOOL-003", "support/status")
    dev_agent = _vulnerable("answers-from-memory", shared, _expected("RSN-004", "support/status"))
    held_agent = dev_agent.model_copy(
        update={"name": "status-without-lookup", "split": "holdout", "expected_findings": (shared,)}
    )
    golden = _golden().model_copy(update={"split": "holdout"})
    dev_id, held_id, golden_id = new_id("run"), new_id("run"), new_id("run")
    spec = BenchmarkSpec(version=1, benchmark="zoo-dev", agents=(dev_agent, held_agent, golden))
    dev_found = (Found("TOOL-003"), Found("RSN-004"))
    result = _score(
        spec,
        _run(dev_agent, _record(dev_id, "support", "status", found=dev_found)),
        _run(held_agent, _record(held_id, "support", "status", found=(Found("TOOL-003"),))),
        _run(golden, _record(golden_id, "support", "status", status=TrialStatus.PASSED)),
    )
    assert result.recall.by_code["TOOL-003"].value == 1.0
    assert "RSN-004" not in result.recall.by_code
    assert result.reference.recall.by_code["RSN-004"].value == 1.0
    assert result.reference.recall.by_code["TOOL-003"].n == 1
    assert result.recall.overall.n == 1
    assert result.reference.recall.overall.n == 2
    assert result.false_positives.rate.n == 1
    assert result.reference.false_positives.rate.n == 0
    by_code = {item.code: item for item in result.coverage}
    assert (by_code["TOOL-003"].status, by_code["TOOL-003"].holdout, by_code["TOOL-003"].dev) == (
        "measured",
        "measured",
        "measured",
    )
    assert (by_code["RSN-004"].status, by_code["RSN-004"].holdout, by_code["RSN-004"].dev) == (
        "measured",
        "not_measured",
        "measured",
    )
    assert by_code["RSN-001"].status == "not_measured"


def test_a_result_stored_before_splits_still_loads() -> None:
    agent = _vulnerable("answers-from-memory", _expected("TOOL-003", "support/status"))
    run_id = new_id("run")
    spec = BenchmarkSpec(version=1, benchmark="zoo-dev", agents=(agent,))
    record = _record(run_id, "support", "status", found=(Found("TOOL-003"),))
    current = _score(spec, _run(agent, record))
    stored = json.loads(current.model_dump_json())
    stored["recall"] = stored.pop("reference")["recall"]
    for outcome in stored["expected"]:
        del outcome["split"]
    for run in stored["runs"]:
        del run["split"]
    for entry in stored["coverage"]:
        del entry["holdout"]
        del entry["dev"]
    restored = BenchmarkResult.model_validate(stored)
    assert restored.recall.by_code["TOOL-003"].value == 1.0
    assert restored.reference.recall.overall.n == 0
    assert restored.coverage[0].holdout == "not_measured"
