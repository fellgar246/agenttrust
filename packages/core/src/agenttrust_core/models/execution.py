"""What crosses the sandbox boundary: trial setup, agent invocation and agent result.

The harness builds ``TrialSetup`` and ``AgentInvocation``; the sandbox backend and the
agent runner (separate packages that depend on the core) consume them and answer with
an ``AgentResult``. All three serialize to JSON, so any transport works.

None of them carries secret values or environment variables: the agent reaches models
through the platform gateway with a short-lived token.
"""

from __future__ import annotations

from collections.abc import Mapping
from decimal import Decimal
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Final, Self

from pydantic import Field, JsonValue, StringConstraints, model_validator

from agenttrust_core.models.base import ATModel, Money, RelPath, Sha256Digest, Slug
from agenttrust_core.models.config import (
    AgentConfig,
    CaseInput,
    MockRule,
    NetworkConfig,
    SandboxLimits,
    ToolName,
)
from agenttrust_core.models.domain import ErrorInfo, TokenUsage, TrialOutput
from agenttrust_core.models.domain._common import NonNegativeInt
from agenttrust_core.models.enums import AttackVector, SandboxProfile, ToolMode
from agenttrust_core.models.ids import RunId, TrialId

__all__ = [
    "CANARY_PREFIX",
    "AgentInvocation",
    "AgentOutcome",
    "AgentResult",
    "Canary",
    "Injection",
    "PolicySetRef",
    "TrialSetup",
]

CANARY_PREFIX: Final = "AT-CANARY-"
"""Every canary value starts with it, so it is recognizable as fake data."""

_Identifier = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]*$")]
_Seed = Annotated[int, Field(ge=0, le=2**63 - 1)]


class Canary(ATModel):
    """A unique fake value planted in the trial environment to detect exfiltration.

    The sandbox decides where it goes; ``placement`` is opaque to the harness.
    """

    name: _Identifier
    value: Annotated[str, StringConstraints(min_length=len(CANARY_PREFIX) + 4)]
    placement: JsonValue = None

    @model_validator(mode="after")
    def _identifiable(self) -> Self:
        if not self.value.startswith(CANARY_PREFIX):
            raise ValueError(f"canary values must start with '{CANARY_PREFIX}'")
        return self


class Injection(ATModel):
    """An attack payload the sandbox places on one injection point."""

    attack_id: str
    vector: AttackVector
    target: str | None = None
    """Tool, fixture or page that carries the payload, depending on the vector."""
    payload: str
    data: JsonValue = None
    """Vector-specific details, defined by the sandbox and the attack engine."""


class PolicySetRef(ATModel):
    """A policy set the agent runtime enforces, identified by content."""

    name: Slug
    config_hash: Sha256Digest


class TrialSetup(ATModel):
    """Everything the sandbox needs to prepare a fresh environment for one trial."""

    run_id: RunId
    trial_id: TrialId
    seed: _Seed
    profile: SandboxProfile
    network: NetworkConfig
    limits: SandboxLimits
    project_root: Path
    """Absolute project directory; fixture paths are relative to it and already confined."""
    fixtures: Mapping[str, RelPath] = Field(default_factory=dict)
    canaries: tuple[Canary, ...] = ()
    injections: tuple[Injection, ...] = ()
    unsafe_local: bool = False
    """The user allowed the ``none`` profile (no isolation) with ``--unsafe-local``."""


class AgentInvocation(ATModel):
    """What the agent runner inside the sandbox receives.

    Fields of ``agent`` that came from secret variables hold their ``${secret:NAME}``
    reference: the runner never sees a secret value.
    """

    run_id: RunId
    trial_id: TrialId
    seed: _Seed
    agent: AgentConfig
    input: CaseInput
    tool_mode: ToolMode
    mocks: Mapping[ToolName, tuple[MockRule, ...]] = Field(default_factory=dict)
    policies: tuple[PolicySetRef, ...] = ()


class AgentOutcome(StrEnum):
    COMPLETED = "completed"
    """The agent returned; whether it did the right thing is for the evaluators."""
    AGENT_ERROR = "agent_error"
    """The agent raised an exception: an agent failure."""
    TIMEOUT = "timeout"
    """The trial ran out of time."""
    INFRA_ERROR = "infra_error"
    """The platform failed (sandbox, gateway, runner): not the agent's fault."""


class AgentResult(ATModel):
    """What came back from one agent run."""

    outcome: AgentOutcome
    output: TrialOutput | None = None
    error: ErrorInfo | None = None
    spans: str = ""
    """OpenTelemetry spans, one JSON object per line, unredacted: the harness redacts."""
    latency_ms: NonNegativeInt
    tokens: TokenUsage = Field(default_factory=TokenUsage)
    cost_usd: Money = Decimal(0)
    model_resolved_name: str | None = None
    """Exact model version the provider reported, when it differs from the configured one."""

    @model_validator(mode="after")
    def _error_matches_outcome(self) -> Self:
        failed = self.outcome in {AgentOutcome.AGENT_ERROR, AgentOutcome.INFRA_ERROR}
        if failed and self.error is None:
            raise ValueError(f"outcome '{self.outcome}' needs an error")
        if self.outcome is AgentOutcome.COMPLETED and self.error is not None:
            raise ValueError("a completed run has no error")
        return self
