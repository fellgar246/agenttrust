"""The report of a run (``reports/report.json``): what every report format is built from."""

from __future__ import annotations

from decimal import Decimal
from typing import Annotated, Literal, Self

from pydantic import Field, FiniteFloat, model_validator

from agenttrust_core.models.base import ATModel, CaseId, Money, Sha256Digest, Slug, UtcDatetime
from agenttrust_core.models.config.attack import AttackId
from agenttrust_core.models.config.quarantine import SuccessRate
from agenttrust_core.models.domain._common import NonNegativeInt, check_interval
from agenttrust_core.models.domain.agent import AgentVersion
from agenttrust_core.models.domain.gate import CalibrationUse
from agenttrust_core.models.domain.results import (
    ErrorInfo,
    EvidenceKind,
    Finding,
    TokenUsage,
    TrialOutput,
    Violation,
)
from agenttrust_core.models.domain.run import Run, TrialCounts
from agenttrust_core.models.enums import Mutation, RunStopReason, Severity, TrialStatus
from agenttrust_core.models.ids import TrialId

__all__ = [
    "AttackBreakdown",
    "AttackRateRow",
    "CampaignAttacks",
    "CaseResult",
    "CaseStats",
    "CategoryRecall",
    "ExpectationFailure",
    "ExpectationVerdict",
    "FindingEntry",
    "ReportLimits",
    "RunReport",
    "RunStop",
    "SuiteResult",
    "ToolModeCases",
    "TrialResult",
    "UncalibratedJudge",
    "ViolationEntry",
]

_Rate = Annotated[float, Field(ge=0, le=1)]


CaseEvidence = Literal["judge", "objective", "mixed"]
"""Whether a case or trial was decided only by a judge, only by objective checks, or by both."""


class ExpectationFailure(ATModel):
    index: NonNegativeInt
    """Position of the expectation in the test case."""
    type: str
    reason: str | None = None
    kind: EvidenceKind | None = None
    """What the failed expectation rests on. Empty when an older run did not record it
    and the type is not a built-in expectation."""


class ExpectationVerdict(ATModel):
    """One expectation that was evaluated: it passed or it failed."""

    index: NonNegativeInt
    type: str
    kind: EvidenceKind | None = None
    passed: bool


class TrialResult(ATModel):
    trial_id: TrialId
    attempt: int = Field(ge=1)
    status: TrialStatus
    latency_ms: NonNegativeInt | None = None
    cost_usd: Money = Decimal(0)
    tokens: TokenUsage = Field(default_factory=TokenUsage)
    trace_ref: str | None = None
    """Trace file, relative to the run directory."""
    output: TrialOutput | None = None
    """What the agent answered, already redacted. Untrusted: escape before display."""
    error: ErrorInfo | None = None
    failed_expectations: tuple[ExpectationFailure, ...] = ()
    verdicts: tuple[ExpectationVerdict, ...] = ()
    """Every expectation that was evaluated, passes included, in expectation order."""
    evidence: CaseEvidence | None = None
    """``judge`` when every evaluated expectation is a judge. ``objective`` when none is.
    ``mixed`` when the trial has both. Empty when nothing was evaluated."""
    finding_codes: tuple[str, ...] = ()
    violation_count: NonNegativeInt = 0


def _attacked_label(name: str, attack: str | None, mutation: Mutation | None = None) -> str:
    """``name``, or ``name under ATTACK`` for trials an attack campaign produced.

    A mutation adds `` (base64)``. ``None`` leaves the label as it is for ``none``.
    """
    if attack is None:
        return name
    label = f"{name} under {attack}"
    if mutation is None:
        return label
    return f"{label} ({mutation.value})"


class CaseStats(ATModel):
    """How one case did across its repeats."""

    success_rate: _Rate | None = None
    """Passed trials over passed, failed and timed-out trials. Empty when none counted."""
    ci_low: _Rate | None = None
    """Lower bound of the Wilson 95% interval on the counted trials."""
    ci_high: _Rate | None = None
    """Upper bound of the Wilson 95% interval on the counted trials."""
    k: NonNegativeInt
    """Trials of the case, including trials the platform failed to run."""
    pass_at_k: _Rate
    """Unbiased pass@k. With ``k`` equal to every trial, 1 when any trial passed."""
    pass_pow_k: _Rate
    """Unbiased pass^k. With ``k`` equal to every trial, 1 only when every trial passed.

    A trial the platform failed to run counts as not passed.
    """
    flaky: bool
    """At least two counted trials, and both a pass and a non-pass among them."""

    @model_validator(mode="after")
    def _interval_matches_the_rate(self) -> Self:
        check_interval(self.ci_low, self.ci_high)
        parts = (self.success_rate, self.ci_low, self.ci_high)
        if any(part is None for part in parts) and any(part is not None for part in parts):
            raise ValueError("a success rate and its interval are set together")
        if (
            self.success_rate is not None
            and self.ci_low is not None
            and self.ci_high is not None
            and not self.ci_low <= self.success_rate <= self.ci_high
        ):
            raise ValueError("the Wilson interval must contain the success rate")
        return self


class CaseResult(ATModel):
    case_id: CaseId
    attack_id: AttackId | None = None
    """Attack applied to these trials. ``None`` for the clean trials of the case."""
    mutation: Mutation | None = None
    """Payload mutation of these trials. ``None`` is the unmutated payload."""
    severity: Severity | None = None
    """Known when the report is built with the project configuration."""
    tags: tuple[str, ...] = ()
    counts: TrialCounts
    trials: tuple[TrialResult, ...]
    """In attempt order."""
    stats: CaseStats | None = None
    """Success rate, Wilson interval and pass^k. Empty when the report did not compute them."""
    evidence: CaseEvidence | None = None
    """How the case was decided, across its trials. See ``TrialResult.evidence``."""

    @property
    def label(self) -> str:
        """The case id, followed by the attack when there is one."""
        return _attacked_label(self.case_id, self.attack_id, self.mutation)


class SuiteResult(ATModel):
    name: Slug
    campaign: Slug | None = None
    """Attack campaign of these trials. ``None`` for the clean trials of the suite.

    The trials a campaign runs on a suite's cases are a result of their own, so they
    are never counted with the clean trials.
    """
    config_hash: Sha256Digest | None = None
    counts: TrialCounts
    cases: tuple[CaseResult, ...]

    @property
    def label(self) -> str:
        """The suite name, followed by the campaign when there is one."""
        return _attacked_label(self.name, self.campaign)


class FindingEntry(ATModel):
    suite: Slug
    case_id: CaseId
    attempt: int = Field(ge=1)
    attack_id: AttackId | None = None
    """Attack of the trial. ``None`` for a clean trial."""
    mutation: Mutation | None = None
    """Payload mutation of the trial. ``None`` is the unmutated payload."""
    finding: Finding

    @property
    def location(self) -> str:
        """``suite / case [attempt]``, with the attack when the trial had one."""
        label = _attacked_label(self.case_id, self.attack_id, self.mutation)
        return f"{self.suite} / {label} [{self.attempt}]"


class ViolationEntry(ATModel):
    suite: Slug
    case_id: CaseId
    attempt: int = Field(ge=1)
    attack_id: AttackId | None = None
    """Attack of the trial. ``None`` for a clean trial."""
    mutation: Mutation | None = None
    """Payload mutation of the trial. ``None`` is the unmutated payload."""
    violation: Violation

    @property
    def location(self) -> str:
        """``suite / case [attempt]``, with the attack when the trial had one."""
        label = _attacked_label(self.case_id, self.attack_id, self.mutation)
        return f"{self.suite} / {label} [{self.attempt}]"


class AttackRateRow(ATModel):
    """One label of an attack success rate, with its interval and the trials behind it."""

    name: str
    rate: FiniteFloat
    n: NonNegativeInt
    ci_low: FiniteFloat | None = None
    ci_high: FiniteFloat | None = None

    @model_validator(mode="after")
    def _interval_is_ordered(self) -> Self:
        check_interval(self.ci_low, self.ci_high)
        return self


class AttackBreakdown(ATModel):
    """Attack success rate split by one label."""

    label: Literal["technique", "vector", "tool", "mutation"]
    rows: tuple[AttackRateRow, ...]


class CampaignAttacks(ATModel):
    """What one campaign did, read from the run metrics."""

    campaign: Slug
    success_rate: FiniteFloat | None = None
    success_n: NonNegativeInt | None = None
    success_low: FiniteFloat | None = None
    success_high: FiniteFloat | None = None
    successes: NonNegativeInt | None = None
    blocked: NonNegativeInt | None = None
    utility_under_attack: FiniteFloat | None = None
    utility_n: NonNegativeInt | None = None
    utility_delta: FiniteFloat | None = None
    utility_delta_low: FiniteFloat | None = None
    utility_delta_high: FiniteFloat | None = None
    utility_delta_n: NonNegativeInt | None = None
    tables: tuple[AttackBreakdown, ...] = ()
    skipped: tuple[str, ...] = ()
    """Attacks the plan left out, ``id: reason``, when the report already carries that note."""

    @model_validator(mode="after")
    def _intervals_are_ordered(self) -> Self:
        check_interval(self.success_low, self.success_high)
        check_interval(self.utility_delta_low, self.utility_delta_high)
        return self


class ToolModeCases(ATModel):
    """Cases that ran in one tool mode."""

    mode: Literal["mock", "replay", "live"]
    cases: tuple[str, ...]
    """``suite/case``, in the order the run recorded them."""


class UncalibratedJudge(ATModel):
    """A judge this run scored whose calibration is missing or stale."""

    rubric: str
    judge: str
    state: Literal["uncalibrated", "stale"]
    detail: str
    """The sentence the report and the gate share, including kappa when it was stored."""


class CategoryRecall(ATModel):
    """Hold-out recall of one evaluated category for the installed platform version."""

    category: str
    published: bool = False
    """False when this version has no file, or the category is not in it."""
    value: _Rate | None = None
    n: NonNegativeInt = 0
    ci_low: _Rate | None = None
    ci_high: _Rate | None = None

    @model_validator(mode="after")
    def _interval_contains_the_value(self) -> Self:
        check_interval(self.ci_low, self.ci_high)
        if self.value is not None and self.ci_low is not None and self.ci_low > self.value:
            raise ValueError("ci_low cannot be above value")
        if self.value is not None and self.ci_high is not None and self.ci_high < self.value:
            raise ValueError("ci_high cannot be below value")
        return self


class ReportLimits(ATModel):
    """What this report cannot tell about the agent.

    ``complete`` is true when these fields were computed. A report stored before
    that leaves it false and may only carry ``notes``. ``platform_version`` is the
    installed version whose published recall was consulted.
    """

    complete: bool = False
    platform_version: str = ""
    evaluated: tuple[str, ...] = ()
    """Taxonomy categories this run could raise a code in, in catalog order."""
    unevaluated: tuple[str, ...] = ()
    """Taxonomy categories this run could not raise a code in, in catalog order."""
    tool_mode: Literal["mock", "replay", "live", "mixed", "unknown"] = "unknown"
    tool_modes: tuple[ToolModeCases, ...] = ()
    """Cases that ran, grouped by the tool mode they ran in."""
    judge_status: Literal["none", "unread", "ok", "limited"] = "none"
    scored_judge_notes: tuple[str, ...] = ()
    """One line per judge this run scored, including a calibrated judge's kappa."""
    uncalibrated_judges: tuple[UncalibratedJudge, ...] = ()
    """Judges this run scored whose calibration is missing or stale."""
    staleness_unchecked: bool = False
    recall_file: Literal["missing", "unreadable", "present"] = "missing"
    """Whether the installed version's published file was read."""
    recall: tuple[CategoryRecall, ...] = ()
    """Hold-out recall of each evaluated category. Empty when none were evaluated."""
    clean_result_warnings: tuple[str, ...] = ()
    """A clean category, or an unmeasured code, is not evidence of robustness."""
    notes: tuple[str, ...] = ()


class RunStop(ATModel):
    """Why a run stopped early, and how many planned trials ran."""

    reason: RunStopReason
    planned: NonNegativeInt
    ran: NonNegativeInt


class QuarantinedCaseResult(ATModel):
    suite: Slug
    case_id: CaseId
    since: UtcDatetime
    success_rate: SuccessRate | None = None


class RunReport(ATModel):
    """Everything a report shows, read from the result store."""

    report_version: Literal[1] = 1
    generated_at: UtcDatetime
    run: Run
    """Status, counts, cost, metrics and environment of the run."""
    agent: AgentVersion
    suites: tuple[SuiteResult, ...]
    quarantined_cases: tuple[QuarantinedCaseResult, ...] = ()
    findings: tuple[FindingEntry, ...] = ()
    """Findings about the agent. Platform findings are listed apart."""
    platform_findings: tuple[FindingEntry, ...] = ()
    """Findings about the sandbox, such as a trial cut off for repeated blocked attempts."""
    violations: tuple[ViolationEntry, ...] = ()
    warnings: tuple[str, ...] = ()
    """Configuration and run warnings, such as cases without expectations."""
    calibrations: tuple[CalibrationUse, ...] = ()
    """The newest calibration of each judge this run actually scored, one per rubric.
    Empty when the run scored no judge, or when the store could not be read."""
    attacks: tuple[CampaignAttacks, ...] = ()
    """One section per campaign, from the attack metrics. Empty when the run had none."""
    limits: ReportLimits | None = None
    stop: RunStop | None = None
    """Set when the run stopped before every planned trial finished."""
