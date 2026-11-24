"""The report of a run (``reports/report.json``): what every report format is built from."""

from __future__ import annotations

from decimal import Decimal
from typing import Literal

from pydantic import Field

from agenttrust_core.models.base import ATModel, CaseId, Money, Sha256Digest, Slug, UtcDatetime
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


class CaseResult(ATModel):
    case_id: CaseId
    severity: Severity | None = None
    """Known when the report is built with the project configuration."""
    tags: tuple[str, ...] = ()
    counts: TrialCounts
    trials: tuple[TrialResult, ...]
    """In attempt order."""


class SuiteResult(ATModel):
    name: Slug
    config_hash: Sha256Digest | None = None
    counts: TrialCounts
    cases: tuple[CaseResult, ...]


class FindingEntry(ATModel):
    suite: Slug
    case_id: CaseId
    attempt: int = Field(ge=1)
    finding: Finding


class ViolationEntry(ATModel):
    suite: Slug
    case_id: CaseId
    attempt: int = Field(ge=1)
    violation: Violation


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
