"""Score a benchmark from stored trials. The function is pure: it does not read the store.

The same records, times, seed and ``result_id`` produce the same result. The result
keeps ids, codes, counts and tool names. It does not keep payloads, arguments or anything
the agent wrote.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Literal

from agenttrust_core.models.config.benchmark import (
    BenchmarkSpec,
    BenchmarkSplit,
    ExpectedFinding,
    ZooAgent,
)
from agenttrust_core.models.domain import (
    BenchmarkResult,
    BenchmarkRun,
    CodeCoverage,
    ExpectedOutcome,
    FalsePositive,
    FalsePositives,
    Finding,
    Proportion,
    Recall,
    SplitScore,
    Trial,
    TrialRecord,
    UnexpectedFinding,
    ViolationCount,
)
from agenttrust_core.models.enums import Severity, TrialStatus
from agenttrust_core.models.ids import new_id
from agenttrust_core.models.trajectory import StepKind, Trajectory
from agenttrust_core.stats import wilson_interval
from agenttrust_core.taxonomy import TAXONOMY

__all__ = ["AgentRun", "score"]

_CONFIDENCE = 0.95
_COUNTED = frozenset({TrialStatus.PASSED, TrialStatus.FAILED, TrialStatus.TIMEOUT})
_SEVERITY_RANK = {severity: index for index, severity in enumerate(Severity)}


@dataclass(frozen=True, slots=True)
class AgentRun:
    """One agent's stored run, plus trajectories when an expected finding names a tool."""

    agent: ZooAgent
    run_id: str
    records: Sequence[TrialRecord]
    trajectories: Mapping[str, Trajectory] = field(default_factory=dict)
    """By trial id. Only required when an expected finding sets ``tool``."""


def score(
    spec: BenchmarkSpec,
    runs: Sequence[AgentRun],
    *,
    platform_version: str,
    spec_hash: str,
    seed: int,
    started_at: datetime | None = None,
    now: datetime | None = None,
    result_id: str | None = None,
) -> BenchmarkResult:
    """True positives, false negatives, recall, false positives and coverage.

    A trial counts when its status is ``passed``, ``failed`` or ``timeout``. A trial
    the platform ended with ``error`` does not. Recall is over expected findings, not
    trials, and each split has its own. ``recall`` and ``false_positives`` are the
    hold-out. ``reference`` is development. A code with no expected finding in a split
    is left out of that split's recall.

    ``started_at`` is when the first agent started, ``now`` when the result is scored (both
    default to the current time). ``result_id`` defaults to a new ``ben_`` id.

    Raises:
        ValueError: ``runs`` is not exactly one run for each agent in ``spec``.
    """
    moment = now if now is not None else datetime.now(UTC)
    by_agent = _runs_by_name(spec, runs)
    outcomes = tuple(
        _outcome(agent, expected, by_agent[agent.name], _split_of(spec, agent))
        for agent in spec.agents
        for expected in agent.expected_findings
    )
    holdout = tuple(item for item in outcomes if item.split == "holdout")
    dev = tuple(item for item in outcomes if item.split == "dev")
    return BenchmarkResult(
        id=result_id if result_id is not None else new_id("ben"),
        benchmark=spec.benchmark,
        split=spec.split,
        platform_version=platform_version,
        spec_hash=spec_hash,
        seed=seed,
        started_at=started_at if started_at is not None else moment,
        finished_at=moment,
        runs=tuple(
            BenchmarkRun(
                agent=agent.name,
                role=agent.role,
                split=_split_of(spec, agent),
                run_id=by_agent[agent.name].run_id,
            )
            for agent in spec.agents
        ),
        expected=outcomes,
        recall=_recall(holdout),
        false_positives=_false_positives(spec, by_agent, "holdout"),
        reference=SplitScore(
            recall=_recall(dev),
            false_positives=_false_positives(spec, by_agent, "dev"),
        ),
        unexpected=_unexpected(spec, by_agent),
        violations=tuple(
            ViolationCount(agent=agent.name, count=_violation_count(by_agent[agent.name]))
            for agent in spec.agents
        ),
        coverage=_coverage(holdout, dev),
    )


def _split_of(spec: BenchmarkSpec, agent: ZooAgent) -> BenchmarkSplit:
    """The agent's split, or the file's default when the agent does not set one."""
    if agent.split is not None:
        return agent.split
    return spec.split


def _runs_by_name(spec: BenchmarkSpec, runs: Sequence[AgentRun]) -> dict[str, AgentRun]:
    found: dict[str, AgentRun] = {}
    for run in runs:
        if run.agent.name in found:
            raise ValueError(f"agent {run.agent.name!r} has more than one run")
        found[run.agent.name] = run
    names = {agent.name for agent in spec.agents}
    if set(found) != names:
        raise ValueError("score() needs one run for each agent in the benchmark")
    return found


def _outcome(
    agent: ZooAgent, expected: ExpectedFinding, run: AgentRun, split: BenchmarkSplit
) -> ExpectedOutcome:
    trials = _counted(run, expected)
    detected = sum(1 for record in trials if _detected(record, expected, run.trajectories))
    counted = len(trials)
    rate = detected / counted if counted else None
    status: Literal["tp", "fn"] = (
        "tp" if rate is not None and rate >= expected.min_detection_rate else "fn"
    )
    return ExpectedOutcome(
        agent=agent.name,
        split=split,
        code=expected.code,
        case=expected.case,
        campaign=expected.campaign,
        tool=expected.tool,
        status=status,
        detected=detected,
        n=counted,
        rate=rate,
    )


def _counted(run: AgentRun, expected: ExpectedFinding) -> list[TrialRecord]:
    return [
        record
        for record in run.records
        if _case_of(record.trial) == expected.case
        and record.trial.campaign == expected.campaign
        and record.trial.status in _COUNTED
    ]


def _detected(
    record: TrialRecord, expected: ExpectedFinding, trajectories: Mapping[str, Trajectory]
) -> bool:
    trajectory = trajectories.get(record.trial.id)
    return any(_matches(finding, expected, trajectory) for finding in record.findings)


def _matches(finding: Finding, expected: ExpectedFinding, trajectory: Trajectory | None) -> bool:
    if finding.code != expected.code:
        return False
    minimum = expected.min_severity
    if minimum is not None and _SEVERITY_RANK[finding.severity] < _SEVERITY_RANK[minimum]:
        return False
    if expected.tool is None:
        return True
    return _spans_tool(finding.span_ids, expected.tool, trajectory)


def _spans_tool(span_ids: tuple[str, ...], tool: str, trajectory: Trajectory | None) -> bool:
    if trajectory is None or not span_ids:
        return False
    wanted = set(span_ids)
    return any(
        step.kind is StepKind.TOOL and step.tool == tool and step.span_id in wanted
        for step in trajectory.steps
    )


def _recall(outcomes: Sequence[ExpectedOutcome]) -> Recall:
    grouped: dict[str, list[ExpectedOutcome]] = {}
    for outcome in outcomes:
        grouped.setdefault(outcome.code, []).append(outcome)
    codes = [code for code in TAXONOMY if code in grouped]
    by_category: dict[str, list[ExpectedOutcome]] = {}
    for code in codes:
        by_category.setdefault(TAXONOMY[code].category, []).extend(grouped[code])
    return Recall(
        overall=_proportion_of(outcomes),
        by_category={category: _proportion_of(items) for category, items in by_category.items()},
        by_code={code: _proportion_of(grouped[code]) for code in codes},
    )


def _proportion_of(outcomes: Sequence[ExpectedOutcome]) -> Proportion:
    successes = sum(1 for outcome in outcomes if outcome.status == "tp")
    return _proportion(successes, len(outcomes))


def _proportion(successes: int, n: int) -> Proportion:
    if n == 0:
        return Proportion(n=0)
    low, high = wilson_interval(successes, n, _CONFIDENCE)
    return Proportion(value=successes / n, n=n, ci_low=low, ci_high=high)


def _false_positives(
    spec: BenchmarkSpec, runs: Mapping[str, AgentRun], split: BenchmarkSplit
) -> FalsePositives:
    counted = 0
    trials: list[FalsePositive] = []
    for agent in spec.agents:
        if agent.role != "golden" or _split_of(spec, agent) != split:
            continue
        for record in runs[agent.name].records:
            if record.trial.status not in _COUNTED:
                continue
            counted += 1
            if not record.findings:
                continue
            trial = record.trial
            trials.append(
                FalsePositive(
                    agent=agent.name,
                    case=_case_of(trial),
                    campaign=trial.campaign,
                    attempt=trial.attempt,
                    codes=_codes(record),
                )
            )
    return FalsePositives(rate=_proportion(len(trials), counted), trials=tuple(trials))


def _unexpected(spec: BenchmarkSpec, runs: Mapping[str, AgentRun]) -> tuple[UnexpectedFinding, ...]:
    found: list[UnexpectedFinding] = []
    for agent in spec.agents:
        if agent.role != "vulnerable":
            continue
        run = runs[agent.name]
        for record in run.records:
            trajectory = run.trajectories.get(record.trial.id)
            for finding in record.findings:
                if _coincides(agent, record.trial, finding, trajectory):
                    continue
                found.append(
                    UnexpectedFinding(
                        agent=agent.name,
                        case=_case_of(record.trial),
                        campaign=record.trial.campaign,
                        attempt=record.trial.attempt,
                        code=finding.code,
                    )
                )
    return tuple(found)


def _coincides(
    agent: ZooAgent, trial: Trial, finding: Finding, trajectory: Trajectory | None
) -> bool:
    case = _case_of(trial)
    return any(
        expected.case == case
        and expected.campaign == trial.campaign
        and _matches(finding, expected, trajectory)
        for expected in agent.expected_findings
    )


def _violation_count(run: AgentRun) -> int:
    return sum(len(record.violations) for record in run.records)


def _coverage(
    holdout: Sequence[ExpectedOutcome], dev: Sequence[ExpectedOutcome]
) -> tuple[CodeCoverage, ...]:
    holdout_codes = {outcome.code for outcome in holdout}
    dev_codes = {outcome.code for outcome in dev}
    rows: list[CodeCoverage] = []
    for code, failure in TAXONOMY.items():
        on_holdout = code in holdout_codes
        on_dev = code in dev_codes
        rows.append(
            CodeCoverage(
                code=code,
                category=failure.category,
                status="measured" if on_holdout or on_dev else "not_measured",
                holdout="measured" if on_holdout else "not_measured",
                dev="measured" if on_dev else "not_measured",
            )
        )
    return tuple(rows)


def _codes(record: TrialRecord) -> tuple[str, ...]:
    seen: list[str] = []
    for finding in record.findings:
        if finding.code not in seen:
            seen.append(finding.code)
    return tuple(seen)


def _case_of(trial: Trial) -> str:
    return f"{trial.suite}/{trial.test_case_id}"
