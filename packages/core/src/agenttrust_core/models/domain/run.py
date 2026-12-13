"""Runs and their aggregates."""

from __future__ import annotations

from collections.abc import Mapping
from decimal import Decimal
from typing import Literal, Self

from pydantic import Field, FiniteFloat, model_validator

from agenttrust_core.models.base import (
    ATModel,
    Money,
    Sha256Digest,
    Slug,
    UtcDatetime,
)
from agenttrust_core.models.config.quarantine import QuarantineEntry
from agenttrust_core.models.domain._common import NonEmptyStr, NonNegativeInt, check_interval
from agenttrust_core.models.domain.agent import AgentVersionId, SuiteVersionRef
from agenttrust_core.models.enums import (
    RunStatus,
    RunStopReason,
    RunTrigger,
    SandboxProfile,
    Severity,
)
from agenttrust_core.models.ids import RunId


class RunEnv(ATModel):
    sdk_version: str | None = None
    core_version: NonEmptyStr
    python: NonEmptyStr
    platform: NonEmptyStr
    ci_provider: str | None = None
    git_branch: str | None = None
    """Branch the run started on. Empty when HEAD is detached and CI does not name one."""


class CostSummary(ATModel):
    usd: Money = Decimal(0)
    """What the agent's model calls cost."""
    input_tokens: NonNegativeInt = 0
    output_tokens: NonNegativeInt = 0
    judge_usd: Money = Decimal(0)
    """What the LLM judges cost, apart from the agent; answers from the cache or a
    cassette cost nothing."""
    judge_input_tokens: NonNegativeInt = 0
    judge_output_tokens: NonNegativeInt = 0
    judgments: NonNegativeInt = 0
    """Expectations an LLM judge scored, from the cache and cassettes included."""

    @property
    def total_usd(self) -> Decimal:
        """Agent and judges together, which is what a budget limits."""
        return self.usd + self.judge_usd


class MetricValue(ATModel):
    value: FiniteFloat
    n: NonNegativeInt | None = None
    ci_low: FiniteFloat | None = None
    ci_high: FiniteFloat | None = None
    labels: Mapping[str, str] = Field(default_factory=dict)
    """Dimensions such as ``{"severity": "critical"}``."""

    @model_validator(mode="after")
    def _interval_is_ordered(self) -> Self:
        check_interval(self.ci_low, self.ci_high)
        return self


class TrialCounts(ATModel):
    total: NonNegativeInt = 0
    passed: NonNegativeInt = 0
    failed: NonNegativeInt = 0
    error: NonNegativeInt = 0
    timeout: NonNegativeInt = 0

    @model_validator(mode="after")
    def _parts_fit_total(self) -> Self:
        if self.passed + self.failed + self.error + self.timeout > self.total:
            raise ValueError("trial counts by status exceed the total")
        return self


class RunSelection(ATModel):
    """The arguments that built a run's plan, so the same plan can be built again.

    A manifest written before this field existed loads with ``selection`` null.
    That run cannot be resumed.
    """

    suites: tuple[str, ...] = ()
    cases: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()
    min_severity: Severity | None = None
    campaigns: tuple[str, ...] = ()
    include_suites: bool = True
    """False when the run was only the attacked trials of its campaigns."""
    model_mode: Literal["live", "replay", "record"] = "live"
    """How the agent's model was served. ``record`` writes cassettes as the trials run."""


class Run(ATModel):
    id: RunId
    quarantine: tuple[QuarantineEntry, ...] = ()
    """Quarantine entries for this agent version when the run started."""
    project: Slug
    agent_version_id: AgentVersionId
    suite_versions: tuple[SuiteVersionRef, ...] = ()
    policy_set_versions: Mapping[str, Sha256Digest] = Field(default_factory=dict)
    gate_versions: Mapping[str, Sha256Digest] = Field(default_factory=dict)
    campaign_versions: Mapping[str, Sha256Digest] = Field(default_factory=dict)
    """Campaigns this run ran, by name. Empty when the run had no campaign."""
    attack_versions: Mapping[str, Sha256Digest] = Field(default_factory=dict)
    """Attacks those campaigns planned, by id. Empty when the run had no campaign."""
    sandbox_profile: SandboxProfile
    seed: int
    cassettes_lock: Sha256Digest | None = None
    """Digest of the cassette lock this run replayed from or recorded into.

    ``None`` when the run neither replayed nor recorded.
    """
    status: RunStatus
    trigger: RunTrigger
    baseline_of: RunId | None = None
    """The candidate this run re-executed, when ``trigger`` is ``baseline``."""
    extends: RunId | None = None
    """The run whose attempts this one continues, when ``trigger`` is ``rerun``.

    The original run is not changed. Attempt numbers start after the ones it stored.
    """
    started_at: UtcDatetime
    finished_at: UtcDatetime | None = None
    heartbeat_at: UtcDatetime | None = None
    stop_reason: RunStopReason | None = None
    """Set when the run stopped before every planned trial finished."""
    planned_trials: NonNegativeInt | None = None
    """Trials the plan contained. ``None`` on runs stored before this field existed."""
    policies_disabled: bool = False
    """The run ran without its policies: no guard around the tool calls and the answer,
    and no violation checked. A gate refuses such a run as a candidate."""
    selection: RunSelection | None = None
    """Filters, campaigns and model mode of the plan. Null on runs stored before it existed."""
    resumptions: tuple[UtcDatetime, ...] = ()
    """When the run was resumed, oldest first. Empty when it never was."""
    env: RunEnv
    metrics: Mapping[str, MetricValue] = Field(default_factory=dict)
    cost: CostSummary = Field(default_factory=CostSummary)
    counts: TrialCounts = Field(default_factory=TrialCounts)

    @model_validator(mode="after")
    def _timestamps_are_ordered(self) -> Self:
        if self.finished_at is not None and self.finished_at < self.started_at:
            raise ValueError("finished_at must not be earlier than started_at")
        if self.status is RunStatus.INTERRUPTED:
            raise ValueError("'interrupted' is derived when reading and is never stored")
        if self.trigger is RunTrigger.RERUN and self.extends is None:
            raise ValueError("a rerun extends another run")
        if self.trigger is not RunTrigger.RERUN and self.extends is not None:
            raise ValueError("extends is set only when trigger is rerun")
        return self
