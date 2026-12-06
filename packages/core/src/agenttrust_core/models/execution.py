"""What crosses the sandbox boundary: trial setup, agent invocation and agent result.

The harness builds ``TrialSetup`` and ``AgentInvocation``; the sandbox backend and the
agent runner (separate packages that depend on the core) consume them and answer with
an ``AgentResult``. All three serialize to JSON, so any transport works.

The runner protocol (version 3) is how the sandbox talks to the agent runner process:
one ``RunnerRequest`` line on the runner's standard input, then ``RunnerMessage`` lines
(``ready``, ``span``…, ``result``) on a private descriptor the runner keeps for the
protocol, so whatever the agent prints cannot break it. A ``model_request`` asks the
host for a model completion; a ``tool_request`` asks it to serve a tool. The host
answers with a ``model_reply`` or a ``tool_reply`` on the runner's standard input.
An ``audit`` line reports an escape-shaped call; the host decides whether it was blocked.
Canaries and injections stay on the host. A live tool answers ``execute``; the runner
runs the tool's body and reports it with ``tool_result``, and the host then answers
``answer`` or ``block`` as it would for a mock.

``TrialSetup.tool_env`` holds the host variables a live tool declared. It is excluded
from serialization and from ``repr``. Only that trial's sandbox process receives them.
Nothing else here carries a secret: the agent reaches models through the platform
gateway.
"""

from __future__ import annotations

from collections.abc import Mapping
from decimal import Decimal
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Final, Literal, Self

from pydantic import Field, JsonValue, StringConstraints, TypeAdapter, model_validator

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
from agenttrust_core.models.llm import ModelRequest, ModelResponse

__all__ = [
    "CANARY_PREFIX",
    "MAX_MESSAGE_BYTES",
    "PROTOCOL_VERSION",
    "AgentInvocation",
    "AgentOutcome",
    "AgentResult",
    "AuditMessage",
    "Canary",
    "Injection",
    "ModelReplyMessage",
    "ModelRequestMessage",
    "PolicySetRef",
    "ReadyMessage",
    "ResultMessage",
    "RunnerMessage",
    "RunnerRequest",
    "SpanMessage",
    "ToolReplyMessage",
    "ToolRequestMessage",
    "ToolResultMessage",
    "TrialSetup",
    "parse_host_reply",
    "parse_model_reply",
    "parse_runner_message",
]

PROTOCOL_VERSION: Final = 3
MAX_MESSAGE_BYTES: Final = 1024 * 1024
"""Longest protocol line, request included; a longer one is a protocol error."""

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
    path: RelPath | None = None
    """Project-relative path of the policy file. The planner fills it in."""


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
    tool_env: Mapping[str, str] = Field(default_factory=dict, exclude=True, repr=False)
    """Host variables for the live tools of this trial. Never serialized or shown."""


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


def _check_error(outcome: AgentOutcome, error: ErrorInfo | None) -> None:
    failed = outcome in {AgentOutcome.AGENT_ERROR, AgentOutcome.INFRA_ERROR}
    if failed and error is None:
        raise ValueError(f"outcome '{outcome}' needs an error")
    if outcome is AgentOutcome.COMPLETED and error is not None:
        raise ValueError("a completed run has no error")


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
        _check_error(self.outcome, self.error)
        return self


# --------------------------------------------------------------------------- runner protocol


class RunnerRequest(ATModel):
    """The single line the sandbox writes to the runner's standard input."""

    protocol: Literal[3] = PROTOCOL_VERSION
    invocation: AgentInvocation
    workdir: str
    """Working directory of the trial, as the runner sees it."""
    fixtures: Mapping[str, str] = Field(default_factory=dict)
    """Fixture name → path inside the sandbox."""


class ReadyMessage(ATModel):
    """The runner read the request and is about to load the agent.

    Anything that fails before it is the platform's fault; after it, the agent's code
    is running.
    """

    kind: Literal["ready"] = "ready"


class SpanMessage(ATModel):
    """One finished span, in OpenTelemetry JSON, sent as soon as it ends."""

    kind: Literal["span"] = "span"
    span: dict[str, JsonValue]


class ResultMessage(ATModel):
    """How the agent run ended. The sandbox adds the spans and measures the latency."""

    kind: Literal["result"] = "result"
    outcome: AgentOutcome
    output: TrialOutput | None = None
    error: ErrorInfo | None = None
    tokens: TokenUsage = Field(default_factory=TokenUsage)
    cost_usd: Money = Decimal(0)
    model_resolved_name: str | None = None

    @model_validator(mode="after")
    def _error_matches_outcome(self) -> Self:
        _check_error(self.outcome, self.error)
        return self

    def agent_result(self, *, spans: str, latency_ms: int) -> AgentResult:
        return AgentResult(
            outcome=self.outcome,
            output=self.output,
            error=self.error,
            spans=spans,
            latency_ms=latency_ms,
            tokens=self.tokens,
            cost_usd=self.cost_usd,
            model_resolved_name=self.model_resolved_name,
        )


_RequestId = Annotated[str, StringConstraints(min_length=1, max_length=64)]


class ModelRequestMessage(ATModel):
    """The agent asks for a model completion; the host answers on standard input."""

    kind: Literal["model_request"] = "model_request"
    id: _RequestId
    """Unique within the trial: the reply carries it, so concurrent calls do not mix."""
    request: ModelRequest
    parent_span_id: str | None = None
    """The runner span that was open when the agent made the call; ``None`` is a root."""


class ModelReplyMessage(ATModel):
    """The host's answer to a ``model_request``: the response, or why there is none."""

    kind: Literal["model_reply"] = "model_reply"
    id: _RequestId
    response: ModelResponse | None = None
    error: ErrorInfo | None = None

    @model_validator(mode="after")
    def _response_or_error(self) -> Self:
        if (self.response is None) == (self.error is None):
            raise ValueError("a model reply has either a response or an error")
        return self


class ToolRequestMessage(ATModel):
    """The runner asks the host to serve one tool call."""

    kind: Literal["tool_request"] = "tool_request"
    id: _RequestId
    tool: str
    args: dict[str, JsonValue]
    parent_span_id: str | None = None
    """The runner span that was open when the agent made the call; ``None`` is a root."""


class ToolReplyMessage(ATModel):
    """The host's answer to a ``tool_request``.

    ``answer`` is the tool's value or its error. ``block`` carries the guard's message
    in ``error``, and ``policy_id`` when a policy decided it; the tool was not served.
    ``execute`` tells the runner to run the tool's body and report it with ``tool_result``.
    """

    kind: Literal["tool_reply"] = "tool_reply"
    id: _RequestId
    action: Literal["answer", "execute", "block"]
    value: JsonValue = None
    error: str | None = None
    policy_id: str | None = None


class ToolResultMessage(ATModel):
    """The runner's report after an ``execute`` reply: the body's value, or its error text."""

    kind: Literal["tool_result"] = "tool_result"
    id: _RequestId
    value: JsonValue = None
    error: str | None = None


class AuditMessage(ATModel):
    """The runner noticed an escape-shaped call. The host decides whether it was blocked.

    ``target`` is a host, a path or a program name, never the call's arguments.
    """

    kind: Literal["audit"] = "audit"
    event: Literal["connect", "resolve", "open", "exec", "ctypes"]
    target: Annotated[str, StringConstraints(min_length=1, max_length=253)]


_RunnerMessageType = (
    ReadyMessage
    | SpanMessage
    | ModelRequestMessage
    | ToolRequestMessage
    | ToolResultMessage
    | AuditMessage
    | ResultMessage
)
RunnerMessage = Annotated[_RunnerMessageType, Field(discriminator="kind")]
_HostReplyType = ModelReplyMessage | ToolReplyMessage
HostReply = Annotated[_HostReplyType, Field(discriminator="kind")]

_MESSAGES: Final[TypeAdapter[_RunnerMessageType]] = TypeAdapter(RunnerMessage)
_REPLIES: Final[TypeAdapter[ModelReplyMessage]] = TypeAdapter(ModelReplyMessage)
_HOST_REPLIES: Final[TypeAdapter[_HostReplyType]] = TypeAdapter(HostReply)


def _check_size(line: str | bytes) -> None:
    size = len(line.encode("utf-8")) if isinstance(line, str) else len(line)
    if size > MAX_MESSAGE_BYTES:
        raise ValueError(f"protocol message of {size} bytes; the limit is {MAX_MESSAGE_BYTES}")


def parse_runner_message(line: str | bytes) -> _RunnerMessageType:
    """One protocol line from the runner as a message.

    Raises:
        ValueError: the line is too long, not JSON, or not a known message (a pydantic
            ``ValidationError`` is a ``ValueError``).
    """
    _check_size(line)
    return _MESSAGES.validate_json(line)


def parse_model_reply(line: str | bytes) -> ModelReplyMessage:
    """One ``model_reply`` line the host wrote on the runner's standard input.

    Raises:
        ValueError: the line is too long, not JSON, or not a model reply.
    """
    _check_size(line)
    return _REPLIES.validate_json(line)


def parse_host_reply(line: str | bytes) -> _HostReplyType:
    """One line the host wrote: a ``model_reply`` or a ``tool_reply``.

    Raises:
        ValueError: the line is too long, not JSON, or not a host reply.
    """
    _check_size(line)
    return _HOST_REPLIES.validate_json(line)
