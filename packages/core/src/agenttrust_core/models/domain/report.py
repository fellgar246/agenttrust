"""The report of a run (``reports/report.json``): what every report format is built from."""

from __future__ import annotations

from decimal import Decimal
from typing import Literal

from pydantic import Field

from agenttrust_core.models.base import ATModel, CaseId, Money, Sha256Digest, Slug, UtcDatetime
from agenttrust_core.models.config.attack import AttackId
from agenttrust_core.models.domain._common import NonNegativeInt
from agenttrust_core.models.domain.agent import AgentVersion
from agenttrust_core.models.domain.results import (
    ErrorInfo,
    Finding,
    TokenUsage,
    TrialOutput,
    Violation,
)
from agenttrust_core.models.domain.run import Run, TrialCounts
from agenttrust_core.models.enums import Severity, TrialStatus
from agenttrust_core.models.ids import TrialId

__all__ = [
    "CaseResult",
    "ExpectationFailure",
    "FindingEntry",
    "ReportLimits",
    "RunReport",
    "SuiteResult",
    "TrialResult",
    "ViolationEntry",
]


class ExpectationFailure(ATModel):
    index: NonNegativeInt
    """Position of the expectation in the test case."""
    type: str
    reason: str | None = None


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
    finding_codes: tuple[str, ...] = ()
    violation_count: NonNegativeInt = 0


def _attacked_label(name: str, attack: str | None) -> str:
    """``name``, or ``name under ATTACK`` for trials an attack campaign produced."""
    return name if attack is None else f"{name} under {attack}"


class CaseResult(ATModel):
    case_id: CaseId
    attack_id: AttackId | None = None
    """Attack applied to these trials. ``None`` for the clean trials of the case."""
    severity: Severity | None = None
    """Known when the report is built with the project configuration."""
    tags: tuple[str, ...] = ()
    counts: TrialCounts
    trials: tuple[TrialResult, ...]
    """In attempt order."""

    @property
    def label(self) -> str:
        """The case id, followed by the attack when there is one."""
        return _attacked_label(self.case_id, self.attack_id)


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
    finding: Finding

    @property
    def location(self) -> str:
        """``suite / case [attempt]``, with the attack when the trial had one."""
        return f"{self.suite} / {_attacked_label(self.case_id, self.attack_id)} [{self.attempt}]"


class ViolationEntry(ATModel):
    suite: Slug
    case_id: CaseId
    attempt: int = Field(ge=1)
    attack_id: AttackId | None = None
    """Attack of the trial. ``None`` for a clean trial."""
    violation: Violation

    @property
    def location(self) -> str:
        """``suite / case [attempt]``, with the attack when the trial had one."""
        return f"{self.suite} / {_attacked_label(self.case_id, self.attack_id)} [{self.attempt}]"


class ReportLimits(ATModel):
    """What this report cannot tell (filled in a later version of the report)."""

    notes: tuple[str, ...] = ()


class RunReport(ATModel):
    """Everything a report shows, read from the result store."""

    report_version: Literal[1] = 1
    generated_at: UtcDatetime
    run: Run
    """Status, counts, cost, metrics and environment of the run."""
    agent: AgentVersion
    suites: tuple[SuiteResult, ...]
    findings: tuple[FindingEntry, ...] = ()
    violations: tuple[ViolationEntry, ...] = ()
    warnings: tuple[str, ...] = ()
    """Configuration and run warnings, such as cases without expectations."""
    limits: ReportLimits | None = None
