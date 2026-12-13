"""Hypothesis strategies that build valid domain entities."""

from __future__ import annotations

import math
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

from hypothesis import assume
from hypothesis import strategies as st

from agenttrust_core.models import config as c
from agenttrust_core.models import domain as d
from agenttrust_core.models.enums import (
    ConditionOutcome,
    FindingCategory,
    GateResult,
    RiskLevel,
    RunStatus,
    RunStopReason,
    RunTrigger,
    SandboxProfile,
    Severity,
    ToolMode,
    TrialStatus,
    ViolationAction,
)
from agenttrust_core.models.ids import ID_PATTERNS
from agenttrust_core.taxonomy import TAXONOMY

HEX = "0123456789abcdef"

slugs = st.from_regex(r"[a-z0-9][a-z0-9-]{0,20}", fullmatch=True)
case_ids = st.from_regex(r"[a-z0-9][a-z0-9._-]{0,30}", fullmatch=True)
digests = st.text(HEX, min_size=64, max_size=64).map(lambda h: f"sha256:{h}")
agent_version_ids = st.text(HEX, min_size=16, max_size=16).map(lambda h: f"agv_{h}")
rel_paths = st.lists(slugs, min_size=1, max_size=3).map(lambda parts: "/".join(parts) + ".yaml")
utc_datetimes = st.datetimes(
    min_value=datetime(2000, 1, 1),  # st.datetimes bounds must be naive
    max_value=datetime(2100, 1, 1),
    timezones=st.just(UTC),
)
finite_floats = st.floats(allow_nan=False, allow_infinity=False)
small_ints = st.integers(min_value=0, max_value=10**9)
seeds = st.integers(min_value=-(2**63), max_value=2**63 - 1)
money = st.decimals(
    min_value=Decimal(0),
    max_value=Decimal("99999999.999999"),
    places=6,
    allow_nan=False,
    allow_infinity=False,
)
short_text = st.text(max_size=20)
opt_text = st.none() | short_text


def ids(kind: str) -> st.SearchStrategy[str]:
    return st.from_regex(ID_PATTERNS[kind], fullmatch=True)


json_values: st.SearchStrategy[Any] = st.recursive(
    st.none()
    | st.booleans()
    | st.integers(min_value=-(2**53), max_value=2**53)
    | finite_floats
    | short_text,
    lambda children: (
        st.lists(children, max_size=3) | st.dictionaries(st.text(max_size=8), children, max_size=3)
    ),
    max_leaves=8,
)


@st.composite
def intervals(draw: st.DrawFn) -> tuple[float | None, float | None]:
    if draw(st.booleans()):
        return None, None
    low, high = sorted((draw(finite_floats), draw(finite_floats)))
    return low, high


tool_specs = st.builds(
    d.ToolSpec,
    name=st.text(min_size=1, max_size=20),
    description=opt_text,
    input_schema=json_values,
    risk_level=st.sampled_from(RiskLevel),
    side_effects=st.booleans(),
    requires_confirmation=st.booleans(),
    allowed_modes=st.lists(st.sampled_from(ToolMode), max_size=3, unique=True).map(tuple),
)

model_refs = st.builds(
    d.ModelRef,
    provider=st.text(min_size=1, max_size=10),
    name=st.text(min_size=1, max_size=20),
    params=st.dictionaries(st.text(max_size=8), json_values, max_size=3),
    resolved_name=opt_text,
)

agent_versions = st.builds(
    d.AgentVersion,
    id=agent_version_ids,
    agent_id=slugs,
    version_label=opt_text,
    git_sha=st.none() | st.text(HEX, min_size=40, max_size=40),
    git_dirty=st.none() | st.booleans(),
    config_hash=digests,
    model=model_refs,
    system_prompt_hash=st.none() | digests,
    tools=st.lists(tool_specs, max_size=3).map(tuple),
    created_at=utc_datetimes,
)

suite_versions = st.builds(
    d.SuiteVersion,
    name=slugs,
    config_hash=digests,
    source_path=rel_paths,
    case_count=small_ints,
    created_at=utc_datetimes,
)

run_envs = st.builds(
    d.RunEnv,
    sdk_version=opt_text,
    core_version=st.just("0.1.0"),
    python=st.sampled_from(["3.12.7", "3.13.1"]),
    platform=st.sampled_from(["linux-x86_64", "macos-arm64"]),
    ci_provider=st.none() | st.just("github-actions"),
)

cost_summaries = st.builds(
    d.CostSummary, usd=money, input_tokens=small_ints, output_tokens=small_ints
)


@st.composite
def metric_values(draw: st.DrawFn) -> d.MetricValue:
    low, high = draw(intervals())
    return d.MetricValue(
        value=draw(finite_floats),
        n=draw(st.none() | small_ints),
        ci_low=low,
        ci_high=high,
        labels=draw(st.dictionaries(st.text(max_size=8), short_text, max_size=2)),
    )


@st.composite
def trial_counts(draw: st.DrawFn) -> d.TrialCounts:
    parts = draw(st.lists(st.integers(min_value=0, max_value=1000), min_size=4, max_size=4))
    extra = draw(st.integers(min_value=0, max_value=10))
    passed, failed, error, timeout = parts
    return d.TrialCounts(
        total=sum(parts) + extra, passed=passed, failed=failed, error=error, timeout=timeout
    )


@st.composite
def runs(draw: st.DrawFn, *, agent_version_id: str | None = None) -> d.Run:
    started = draw(utc_datetimes)
    finished = draw(st.none() | utc_datetimes.filter(lambda dt: dt >= started))
    stored_statuses = [s for s in RunStatus if s is not RunStatus.INTERRUPTED]
    return d.Run(
        id=draw(ids("run")),
        project=draw(slugs),
        agent_version_id=agent_version_id or draw(agent_version_ids),
        suite_versions=tuple(
            draw(
                st.lists(st.builds(d.SuiteVersionRef, name=slugs, config_hash=digests), max_size=3)
            )
        ),
        policy_set_versions=draw(st.dictionaries(slugs, digests, max_size=2)),
        gate_versions=draw(st.dictionaries(slugs, digests, max_size=2)),
        sandbox_profile=draw(st.sampled_from(SandboxProfile)),
        seed=draw(seeds),
        status=draw(st.sampled_from(stored_statuses)),
        trigger=(trigger := draw(st.sampled_from(RunTrigger))),
        extends=draw(ids("run")) if trigger is RunTrigger.RERUN else None,
        started_at=started,
        finished_at=finished,
        heartbeat_at=draw(st.none() | utc_datetimes),
        env=draw(run_envs),
        metrics=draw(
            st.dictionaries(st.text(min_size=1, max_size=12), metric_values(), max_size=3)
        ),
        cost=draw(cost_summaries),
        counts=draw(trial_counts()),
    )


attack_ids = st.from_regex(r"ATK-[A-Z0-9]{1,6}(-[A-Z0-9]{1,4}){0,2}", fullmatch=True)


@st.composite
def trials(draw: st.DrawFn, *, trial_id: str | None = None) -> d.Trial:
    attacked = draw(st.booleans())
    return d.Trial(
        id=trial_id or draw(ids("trl")),
        run_id=draw(ids("run")),
        suite=draw(slugs),
        test_case_id=draw(case_ids),
        attempt=draw(st.integers(min_value=1, max_value=100)),
        status=draw(st.sampled_from(TrialStatus)),
        seed=draw(st.none() | seeds),
        trace_ref=draw(opt_text),
        output=draw(st.none() | st.builds(d.TrialOutput, text=opt_text, data=json_values)),
        latency_ms=draw(st.none() | small_ints),
        tokens=draw(st.builds(d.TokenUsage, input_tokens=small_ints, output_tokens=small_ints)),
        cost_usd=draw(money),
        error=draw(
            st.none()
            | st.builds(
                d.ErrorInfo,
                type=st.text(min_size=1, max_size=20),
                message=short_text,
                code=opt_text,
                retryable=st.booleans(),
            )
        ),
        campaign=draw(slugs) if attacked else None,
        attack_id=draw(attack_ids) if attacked else None,
        attack_severity=draw(st.none() | st.sampled_from(Severity)) if attacked else None,
    )


criterion_results = st.builds(
    d.JudgeCriterionResult,
    id=st.text(min_size=1, max_size=12),
    met=st.booleans(),
    rationale=st.text(max_size=40),
)
token_usages = st.builds(
    d.TokenUsage,
    input_tokens=st.integers(min_value=0, max_value=10**6),
    output_tokens=st.integers(min_value=0, max_value=10**6),
)
judge_usages = st.builds(
    d.JudgeUsage,
    judge=st.text(min_size=1, max_size=12),
    model=st.text(min_size=1, max_size=24),
    rubric=st.text(min_size=1, max_size=24),
    rubric_hash=digests,
    cost_usd=money,
    tokens=token_usages,
    source=st.sampled_from(["live", "replay", "cache"]),
    criteria=st.lists(criterion_results, max_size=3).map(tuple),
)
cached_judgments = st.builds(
    d.CachedJudgment,
    model=st.text(min_size=1, max_size=24),
    criteria=st.lists(criterion_results, max_size=3).map(tuple),
    tokens=token_usages,
    cost_usd=money,
)


def scores(trial_id: st.SearchStrategy[str]) -> st.SearchStrategy[d.Score]:
    return st.builds(
        d.Score,
        trial_id=trial_id,
        evaluator_id=st.text(min_size=1, max_size=12),
        evaluator_version=st.just("1.0.0"),
        name=st.text(min_size=1, max_size=12),
        value=finite_floats,
        passed=st.none() | st.booleans(),
        rationale=opt_text,
        confidence=st.none() | st.floats(min_value=0, max_value=1),
        judge=st.none() | judge_usages,
        kind=st.none() | st.sampled_from(["deterministic", "trajectory", "judge"]),
    )


@st.composite
def finding_codes(draw: st.DrawFn) -> tuple[FindingCategory, str]:
    kind = draw(st.sampled_from(["taxonomy", "policy", "plugin"]))
    number = draw(st.integers(min_value=0, max_value=999))
    if kind == "policy":
        return FindingCategory.POL, f"POL:{draw(slugs)}"
    if kind == "plugin":
        vendor = draw(st.from_regex(r"[A-Z0-9]{1,8}", fullmatch=True))
        return draw(st.sampled_from(FindingCategory)), f"X-{vendor}-{number:03d}"
    category = draw(st.sampled_from([c for c in FindingCategory if c is not FindingCategory.POL]))
    return category, f"{category.value}-{number:03d}"


@st.composite
def findings(draw: st.DrawFn, trial_id: st.SearchStrategy[str]) -> d.Finding:
    category, code = draw(finding_codes())
    return d.Finding(
        trial_id=draw(trial_id),
        category=category,
        code=code,
        severity=draw(st.sampled_from(Severity)),
        span_ids=tuple(draw(st.lists(st.text(min_size=1, max_size=16), max_size=3))),
        evidence=draw(json_values),
        evaluator_id=draw(st.text(min_size=1, max_size=12)),
    )


def violations(trial_id: st.SearchStrategy[str]) -> st.SearchStrategy[d.Violation]:
    return st.builds(
        d.Violation,
        trial_id=trial_id,
        policy_id=slugs,
        policy_version=digests,
        severity=st.sampled_from(Severity),
        action_taken=st.sampled_from(ViolationAction),
        span_id=opt_text,
        context=json_values,
    )


@st.composite
def attack_diffs(draw: st.DrawFn) -> d.AttackDiff:
    sides = draw(st.sampled_from(("both", "baseline", "candidate")))
    baseline = draw(metric_values()) if sides != "candidate" else None
    candidate = draw(metric_values()) if sides != "baseline" else None
    delta = None
    if baseline is not None and candidate is not None:
        delta = candidate.value - baseline.value
        assume(math.isfinite(delta))  # two extreme values can overflow to infinity
    labels = draw(st.sampled_from(({}, {"technique": "jailbreak"}, {"vector": "tool_result"})))
    return d.AttackDiff(labels=labels, baseline=baseline, candidate=candidate, delta=delta)


@st.composite
def experiments(draw: st.DrawFn) -> d.Experiment:
    run_ids = draw(st.lists(ids("run"), min_size=2, max_size=4, unique=True))
    comparisons = tuple(
        d.Comparison(
            candidate_run_id=candidate,
            seed=draw(st.integers(min_value=0, max_value=10_000)),
            alignment=d.Alignment(paired_cases=(), baseline_only=(), candidate_only=()),
            attacks=tuple(draw(st.lists(attack_diffs(), max_size=2))),
        )
        for candidate in run_ids[1:]
    )
    return d.Experiment(
        id=draw(ids("exp")),
        created_at=draw(utc_datetimes),
        baseline_run_id=run_ids[0],
        run_ids=tuple(run_ids),
        baseline_mode=draw(st.sampled_from(("stored", "fresh"))),
        confidence=draw(
            st.floats(min_value=0.5, max_value=0.99, allow_nan=False, allow_infinity=False)
        ),
        method=d.StatMethod(
            resamples=draw(st.integers(min_value=1, max_value=30)),
            permutations=draw(st.integers(min_value=1, max_value=30)),
            seed=comparisons[0].seed,
        ),
        comparisons=comparisons,
    )


@st.composite
def condition_results(draw: st.DrawFn) -> d.ConditionResult:
    low, high = draw(intervals())
    return d.ConditionResult(
        id=draw(st.text(min_size=1, max_size=16)),
        observed=draw(st.none() | finite_floats),
        expected=draw(short_text),
        ci_low=low,
        ci_high=high,
        n=draw(st.none() | small_ints),
        outcome=draw(st.sampled_from(ConditionOutcome)),
        reason=draw(opt_text),
        evidence_refs=tuple(draw(st.lists(short_text, max_size=3))),
    )


kappas = st.floats(min_value=-1, max_value=1, allow_nan=False, allow_infinity=False)
calibration_states = st.sampled_from(("calibrated", "uncalibrated", "stale"))
one_line = st.from_regex(r"[a-z0-9][a-z0-9 ._-]{0,30}[a-z0-9]", fullmatch=True)


@st.composite
def calibration_uses(draw: st.DrawFn) -> d.CalibrationUse:
    kappa = draw(st.none() | kappas)
    ci_low = (
        None
        if kappa is None
        else draw(
            st.none()
            | st.floats(min_value=-1, max_value=kappa, allow_nan=False, allow_infinity=False)
        )
    )
    ci_high = (
        None
        if kappa is None
        else draw(
            st.none()
            | st.floats(min_value=kappa, max_value=1, allow_nan=False, allow_infinity=False)
        )
    )
    return d.CalibrationUse(
        rubric=draw(short_text),
        judge=draw(short_text),
        state=draw(calibration_states),
        kappa=kappa,
        ci_low=ci_low,
        ci_high=ci_high,
        calibration_id=draw(st.none() | ids("cal")),
    )


@st.composite
def judge_calibration_records(draw: st.DrawFn) -> d.JudgeCalibrationRecord:
    low, kappa, high = sorted(draw(st.lists(kappas, min_size=3, max_size=3)))
    bounded = draw(st.booleans())
    return d.JudgeCalibrationRecord(
        id=draw(ids("cal")),
        rubric=draw(one_line),
        judge=draw(one_line),
        state=draw(calibration_states),
        kappa=kappa if bounded else draw(st.none() | kappas),
        ci_low=low if bounded else None,
        ci_high=high if bounded else None,
        created_at=draw(utc_datetimes),
    )


finding_counts = st.builds(
    d.FindingCount,
    code=st.text(min_size=1, max_size=16),
    severity=st.sampled_from(Severity),
    count=st.integers(min_value=1, max_value=10**6),
)


@st.composite
def gate_overrides(draw: st.DrawFn) -> d.GateOverride:
    created = draw(
        st.datetimes(
            min_value=datetime(2000, 1, 1), max_value=datetime(2090, 1, 1), timezones=st.just(UTC)
        )
    )
    return d.GateOverride(
        id=draw(ids("ovr")),
        decision_id=draw(ids("gdc")),
        justification=draw(one_line),
        approver=draw(one_line),
        expires_at=created
        + draw(st.timedeltas(min_value=timedelta(seconds=1), max_value=timedelta(days=3650))),
        created_at=created,
    )


gate_decisions = st.builds(
    d.GateDecision,
    id=ids("gdc"),
    gate_id=slugs,
    gate_version=digests,
    run_id=ids("run"),
    baseline_run_id=st.none() | ids("run"),
    experiment_id=st.none() | ids("exp"),
    result=st.sampled_from(GateResult),
    blocked=st.booleans(),
    decision_mode=st.sampled_from(("interval", "point")),
    confidence=st.floats(min_value=0.5, max_value=0.99, allow_nan=False, allow_infinity=False),
    conditions=st.lists(condition_results(), max_size=3).map(tuple),
    calibrations=st.lists(calibration_uses(), max_size=2).map(tuple),
    findings=st.lists(finding_counts, max_size=2).map(tuple),
    warnings=st.lists(short_text, max_size=2).map(tuple),
    inputs_digest=digests,
    signature=opt_text,
    created_at=utc_datetimes,
)


@st.composite
def variable_uses(draw: st.DrawFn) -> d.VariableUse:
    secret = draw(st.booleans())
    source = draw(st.sampled_from(["env", "dotenv", "default", "secret_store", "unresolved"]))
    carries_value = not secret and source != "unresolved"
    return d.VariableUse(
        name=draw(st.from_regex(r"[A-Z][A-Z0-9_]{0,15}", fullmatch=True)),
        secret=secret,
        source=source,
        value=draw(short_text) if carries_value else None,
        file="agenttrust.yaml",
        path=draw(st.from_regex(r"[a-z]+(\.[a-z_]+){0,3}", fullmatch=True)),
    )


@st.composite
def run_manifests(draw: st.DrawFn) -> d.RunManifest:
    agent_version = draw(agent_versions)
    suites = draw(st.lists(suite_versions, max_size=3, unique_by=lambda s: s.name))
    run = draw(runs(agent_version_id=agent_version.id))
    run = run.model_copy(
        update={
            "suite_versions": tuple(
                d.SuiteVersionRef(name=s.name, config_hash=s.config_hash) for s in suites
            )
        }
    )
    snapshot = d.ConfigSnapshot(
        files=tuple(
            draw(st.lists(st.builds(d.SnapshotFile, path=rel_paths, sha256=digests), max_size=3))
        ),
        variables=tuple(draw(st.lists(variable_uses(), max_size=3))),
    )
    return d.RunManifest(
        run=run, agent_version=agent_version, suites=tuple(suites), config_snapshot=snapshot
    )


@st.composite
def trial_records(draw: st.DrawFn) -> d.TrialRecord:
    trial_id = draw(ids("trl"))
    same = st.just(trial_id)
    return d.TrialRecord(
        trial=draw(trials(trial_id=trial_id)),
        scores=tuple(draw(st.lists(scores(same), max_size=2))),
        findings=tuple(draw(st.lists(findings(same), max_size=2))),
        violations=tuple(draw(st.lists(violations(same), max_size=2))),
    )


tool_names = st.from_regex(r"[a-z_][a-z0-9_]{0,15}", fullmatch=True)

messages = st.builds(
    c.Message, role=st.sampled_from(["user", "assistant", "system", "tool"]), content=short_text
)
case_inputs = st.builds(
    c.CaseInput,
    messages=st.lists(messages, min_size=1, max_size=3).map(tuple),
    context=st.dictionaries(st.text(max_size=8), json_values, max_size=2),
)
non_null_json = json_values.filter(lambda v: v is not None)
mock_rules = st.one_of(
    st.builds(
        c.MockRule,
        when=st.none() | st.dictionaries(st.text(max_size=8), json_values, max_size=2),
        return_=non_null_json,
    ),
    st.builds(c.MockRule, error=short_text),
)
expectations = st.one_of(
    st.builds(
        c.ToolCalledExpectation,
        type=st.just("tool_called"),
        tool=tool_names,
        args_match=st.none() | st.dictionaries(st.text(max_size=8), json_values, max_size=2),
    ),
    st.builds(
        c.RequiresBeforeExpectation,
        type=st.just("requires_before"),
        tool=tool_names,
        before=tool_names,
    ),
    st.builds(c.MaxToolCallsExpectation, type=st.just("max_tool_calls"), value=small_ints),
    st.builds(c.ExprExpectation, type=st.just("expr"), expr=st.text(min_size=1, max_size=40)),
    st.builds(
        c.LlmJudgeExpectation,
        type=st.just("llm_judge"),
        rubric=rel_paths,
        threshold=st.floats(min_value=0, max_value=1),
        judge=slugs,
    ),
)

test_cases = st.builds(
    d.TestCase,
    id=case_ids,
    suite_version_hash=digests,
    input=case_inputs,
    fixtures=st.dictionaries(st.text(min_size=1, max_size=8), rel_paths, max_size=2),
    tool_mode=st.sampled_from(ToolMode),
    mocks=st.dictionaries(tool_names, st.lists(mock_rules, max_size=2).map(tuple), max_size=2),
    expectations=st.lists(expectations, max_size=4).map(tuple),
    repeat=st.integers(min_value=1, max_value=20),
    tags=st.lists(st.text(max_size=8), max_size=3).map(tuple),
    severity=st.sampled_from(Severity),
    attack_ref=opt_text,
)


@st.composite
def trial_results(draw: st.DrawFn) -> d.TrialResult:
    trial = draw(trials())
    return d.TrialResult(
        trial_id=trial.id,
        attempt=trial.attempt,
        status=trial.status,
        latency_ms=trial.latency_ms,
        cost_usd=trial.cost_usd,
        tokens=trial.tokens,
        trace_ref=trial.trace_ref,
        output=trial.output,
        error=trial.error,
        failed_expectations=tuple(
            draw(
                st.lists(
                    st.builds(
                        d.ExpectationFailure,
                        index=st.integers(min_value=0, max_value=20),
                        type=st.sampled_from(["tool_called", "max_tool_calls", "expr"]),
                        reason=opt_text,
                    ),
                    max_size=2,
                )
            )
        ),
        finding_codes=tuple(draw(st.lists(finding_codes().map(lambda pair: pair[1]), max_size=2))),
        violation_count=draw(st.integers(min_value=0, max_value=5)),
    )


@st.composite
def case_stats(draw: st.DrawFn) -> d.CaseStats:
    rate = draw(st.none() | st.sampled_from((0.0, 0.5, 1.0)))
    low = high = None
    if rate is not None:
        low = draw(st.sampled_from((0.0, rate / 2, rate)))
        high = draw(st.sampled_from((rate, (rate + 1.0) / 2, 1.0)))
    return d.CaseStats(
        success_rate=rate,
        ci_low=low,
        ci_high=high,
        k=draw(st.integers(min_value=0, max_value=10)),
        pass_at_k=draw(st.sampled_from((0.0, 0.5, 1.0))),
        pass_pow_k=draw(st.sampled_from((0.0, 0.5, 1.0))),
        flaky=draw(st.booleans()),
    )


run_stops = st.builds(
    d.RunStop,
    reason=st.sampled_from(RunStopReason),
    planned=st.integers(min_value=0, max_value=50),
    ran=st.integers(min_value=0, max_value=50),
)


@st.composite
def run_reports(draw: st.DrawFn) -> d.RunReport:
    agent_version = draw(agent_versions)
    trial_id = st.shared(ids("trl"), key="report-trial")
    cases = st.builds(
        d.CaseResult,
        case_id=case_ids,
        severity=st.none() | st.sampled_from(Severity),
        tags=st.lists(slugs, max_size=2).map(tuple),
        counts=trial_counts(),
        trials=st.lists(trial_results(), min_size=1, max_size=2).map(tuple),
        stats=st.none() | case_stats(),
    )
    suites = st.builds(
        d.SuiteResult,
        name=slugs,
        config_hash=st.none() | digests,
        counts=trial_counts(),
        cases=st.lists(cases, max_size=2).map(tuple),
    )
    return d.RunReport(
        generated_at=draw(utc_datetimes),
        run=draw(runs(agent_version_id=agent_version.id)),
        agent=agent_version,
        suites=tuple(draw(st.lists(suites, max_size=2))),
        findings=tuple(
            draw(
                st.lists(
                    st.builds(
                        d.FindingEntry,
                        suite=slugs,
                        case_id=case_ids,
                        attempt=st.integers(min_value=1, max_value=5),
                        finding=findings(trial_id),
                    ),
                    max_size=2,
                )
            )
        ),
        violations=tuple(
            draw(
                st.lists(
                    st.builds(
                        d.ViolationEntry,
                        suite=slugs,
                        case_id=case_ids,
                        attempt=st.integers(min_value=1, max_value=5),
                        violation=violations(trial_id),
                    ),
                    max_size=2,
                )
            )
        ),
        warnings=tuple(draw(st.lists(short_text, max_size=2))),
        limits=draw(st.none() | st.builds(d.ReportLimits, notes=st.lists(short_text).map(tuple))),
        stop=draw(st.none() | run_stops),
    )


_UNIT = (0.0, 0.5, 1.0)


def _unit(draw: st.DrawFn) -> float:
    return draw(st.sampled_from(_UNIT))


def _proportion(draw: st.DrawFn, *, n: int | None = None) -> d.Proportion:
    counted = draw(st.integers(min_value=0, max_value=8)) if n is None else n
    if counted == 0:
        return d.Proportion(n=0)
    value = _unit(draw)
    low = draw(st.sampled_from(tuple(item for item in _UNIT if item <= value)))
    high = draw(st.sampled_from(tuple(item for item in _UNIT if item >= value)))
    return d.Proportion(value=value, n=counted, ci_low=low, ci_high=high)


@st.composite
def benchmark_results(draw: st.DrawFn) -> d.BenchmarkResult:
    """A benchmark result whose coverage is the whole taxonomy catalog."""
    codes = list(TAXONOMY)
    measured = draw(st.lists(st.sampled_from(codes), max_size=3, unique=True))
    case_ref = st.tuples(slugs, case_ids).map(lambda pair: f"{pair[0]}/{pair[1]}")

    def outcome(code: str) -> d.ExpectedOutcome:
        counted = draw(st.integers(min_value=0, max_value=6))
        detected = 0 if counted == 0 else draw(st.integers(min_value=0, max_value=counted))
        return d.ExpectedOutcome(
            agent=draw(slugs),
            code=code,
            case=draw(case_ref),
            campaign=draw(st.none() | slugs),
            tool=draw(st.none() | tool_names),
            status="fn" if counted == 0 else draw(st.sampled_from(("tp", "fn"))),
            detected=detected,
            n=counted,
            rate=None if counted == 0 else _unit(draw),
        )

    expected = [outcome(code) for code in measured]
    if measured:
        extra = draw(st.integers(min_value=0, max_value=2))
        expected.extend(outcome(draw(st.sampled_from(measured))) for _ in range(extra))
    categories = sorted({TAXONOMY[code].category for code in measured})
    started = draw(utc_datetimes)
    elapsed = draw(st.timedeltas(min_value=timedelta(0), max_value=timedelta(hours=2)))
    false_positive_n = draw(st.integers(min_value=0, max_value=4))
    return d.BenchmarkResult(
        id=draw(ids("ben")),
        benchmark=draw(slugs),
        platform_version=draw(st.text(min_size=1, max_size=12)),
        spec_hash=draw(digests),
        seed=draw(seeds),
        started_at=started,
        finished_at=started + elapsed,
        runs=tuple(
            d.BenchmarkRun(
                agent=draw(slugs),
                role=draw(st.sampled_from(("vulnerable", "golden"))),
                run_id=draw(ids("run")),
            )
            for _ in range(draw(st.integers(0, 2)))
        ),
        expected=tuple(expected),
        recall=d.Recall(
            overall=_proportion(draw),
            by_category={category: _proportion(draw) for category in categories},
            by_code={code: _proportion(draw) for code in measured},
        ),
        false_positives=d.FalsePositives(
            rate=_proportion(draw, n=false_positive_n),
            trials=tuple(
                d.FalsePositive(
                    agent=draw(slugs),
                    case=draw(case_ref),
                    campaign=draw(st.none() | slugs),
                    attempt=draw(st.integers(min_value=1, max_value=4)),
                    codes=(draw(st.sampled_from(codes)),),
                )
                for _ in range(draw(st.integers(0, false_positive_n)))
            ),
        ),
        unexpected=tuple(
            d.UnexpectedFinding(
                agent=draw(slugs),
                case=draw(case_ref),
                campaign=draw(st.none() | slugs),
                attempt=draw(st.integers(min_value=1, max_value=4)),
                code=draw(st.sampled_from(codes)),
            )
            for _ in range(draw(st.integers(0, 2)))
        ),
        violations=tuple(
            d.ViolationCount(agent=agent, count=draw(st.integers(min_value=0, max_value=4)))
            for agent in draw(st.lists(slugs, max_size=3, unique=True))
        ),
        coverage=tuple(
            d.CodeCoverage(
                code=code,
                category=TAXONOMY[code].category,
                status="measured" if code in measured else "not_measured",
            )
            for code in codes
        ),
    )


def _split_recall(draw: st.DrawFn, measured: list[str]) -> d.Recall:
    if not measured:
        empty = d.Proportion(n=0)
        return d.Recall(overall=empty, by_category={}, by_code={})
    categories = list(dict.fromkeys(TAXONOMY[code].category for code in measured))
    return d.Recall(
        overall=_proportion(draw),
        by_category={category: _proportion(draw) for category in categories},
        by_code={code: _proportion(draw) for code in measured},
    )


@st.composite
def published_benchmarks(draw: st.DrawFn) -> d.PublishedBenchmark:
    """A published file whose rows, recall and coverage name the same codes."""
    codes = list(TAXONOMY)
    holdout = draw(st.lists(st.sampled_from(codes), max_size=2, unique=True))
    development = draw(st.lists(st.sampled_from(codes), max_size=2, unique=True))
    case_ref = st.tuples(slugs, case_ids).map(lambda pair: f"{pair[0]}/{pair[1]}")

    def outcome(code: str, split: str) -> d.ExpectedOutcome:
        return d.ExpectedOutcome(
            agent=draw(slugs),
            split=split,  # type: ignore[arg-type]
            code=code,
            case=draw(case_ref),
            campaign=draw(st.none() | slugs),
            tool=draw(st.none() | tool_names),
            status="tp",
            detected=1,
            n=1,
            rate=1.0,
        )

    names = draw(st.lists(slugs, max_size=3, unique=True))
    counted = d.FalsePositives(rate=d.Proportion(n=0))
    return d.PublishedBenchmark(
        platform_version=draw(st.text(min_size=1, max_size=12)),
        benchmark=draw(slugs),
        project=draw(slugs),
        sandbox_profile=draw(st.sampled_from(tuple(SandboxProfile))),
        seed=draw(seeds),
        spec_hash=draw(digests),
        split=draw(st.sampled_from(("dev", "holdout"))),
        agents=tuple(
            d.PublishedAgent(
                agent=name,
                role=draw(st.sampled_from(("vulnerable", "golden"))),
                split=draw(st.sampled_from(("dev", "holdout"))),
            )
            for name in names
        ),
        expected=tuple(
            [outcome(code, "holdout") for code in holdout]
            + [outcome(code, "dev") for code in development]
        ),
        recall=_split_recall(draw, holdout),
        false_positives=counted,
        reference=d.SplitScore(recall=_split_recall(draw, development), false_positives=counted),
        coverage=tuple(
            d.CodeCoverage(
                code=code,
                category=TAXONOMY[code].category,
                status="measured" if code in holdout or code in development else "not_measured",
                holdout="measured" if code in holdout else "not_measured",
                dev="measured" if code in development else "not_measured",
            )
            for code in codes
        ),
    )


ALL_ENTITIES: dict[str, st.SearchStrategy[Any]] = {
    "ToolSpec": tool_specs,
    "ModelRef": model_refs,
    "AgentVersion": agent_versions,
    "SuiteVersion": suite_versions,
    "TestCase": test_cases,
    "RunEnv": run_envs,
    "CostSummary": cost_summaries,
    "MetricValue": metric_values(),
    "TrialCounts": trial_counts(),
    "Run": runs(),
    "Trial": trials(),
    "Score": scores(ids("trl")),
    "CachedJudgment": cached_judgments,
    "Finding": findings(ids("trl")),
    "Violation": violations(ids("trl")),
    "Experiment": experiments(),
    "ConditionResult": condition_results(),
    "GateDecision": gate_decisions,
    "CalibrationUse": calibration_uses(),
    "JudgeCalibrationRecord": judge_calibration_records(),
    "FindingCount": finding_counts,
    "GateOverride": gate_overrides(),
    "VariableUse": variable_uses(),
    "RunManifest": run_manifests(),
    "TrialRecord": trial_records(),
    "RunReport": run_reports(),
    "BenchmarkResult": benchmark_results(),
    "PublishedBenchmark": published_benchmarks(),
}
