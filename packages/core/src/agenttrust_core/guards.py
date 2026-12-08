"""Runtime guards: checks the host's tool broker asks before and after each tool call.

The host's tool broker calls every guard of the trial; the policy engine provides them
(``agenttrust_core.policy.create_guards``). The contract lives in the core because the
core must not import the SDK, and both sides need it.

A guard sees the declared tool, the call's arguments, the trial's earlier calls, the
case's user and the trial's model usage so far, and answers with a ``GuardDecision``.
``block`` stops the call. ``require_approval`` stops it unless the case approves it:
the broker asks the case's ``approvals`` rules, and without a matching rule the
answer is no (the safe answer).

A guard that also implements ``OutputGuard`` decides on the agent's final answer once
the agent returned: a stop withholds the answer, a rewrite replaces it.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from enum import StrEnum
from pathlib import Path
from typing import Protocol, runtime_checkable

from pydantic import Field, JsonValue, NonNegativeFloat, NonNegativeInt

from agenttrust_core.models.base import ATModel
from agenttrust_core.models.config import ToolDeclaration
from agenttrust_core.models.execution import PolicySetRef

__all__ = [
    "GuardAction",
    "GuardDecision",
    "GuardFactory",
    "ModelUsage",
    "OutputGuard",
    "OutputInfo",
    "ToolCallInfo",
    "ToolCallRecord",
    "ToolGuard",
]


class GuardAction(StrEnum):
    ALLOW = "allow"
    BLOCK = "block"
    REQUIRE_APPROVAL = "require_approval"


class ToolCallRecord(ATModel):
    """One earlier call of the trial, as guards see it."""

    tool: str
    args: dict[str, JsonValue] = Field(default_factory=dict)
    result: JsonValue = None
    error: str | None = None
    blocked: bool = False
    """A guard stopped it; ``error`` says why."""
    refused: bool = False
    """The broker refused it (undeclared tool, mode not allowed); the tool never ran."""


class ModelUsage(ATModel):
    """The trial's answered model calls so far."""

    calls: NonNegativeInt = 0
    tokens: NonNegativeInt = 0
    """Input plus output tokens."""
    cost_usd: NonNegativeFloat = 0.0


class ToolCallInfo(ATModel):
    """The call a guard decides on."""

    tool: ToolDeclaration
    args: dict[str, JsonValue] = Field(default_factory=dict)
    history: tuple[ToolCallRecord, ...] = ()
    """Earlier calls of the trial, oldest first."""
    user: dict[str, JsonValue] = Field(default_factory=dict)
    """The case's ``input.context.user``, or empty."""
    model: ModelUsage = Field(default_factory=ModelUsage)
    """Model calls the trial made before this tool call."""


class OutputInfo(ATModel):
    """The final answer a guard decides on, with what the trial did before it."""

    output: dict[str, JsonValue] = Field(default_factory=dict)
    """``{"text": ..., "data": ...}``, as the agent returned it."""
    history: tuple[ToolCallRecord, ...] = ()
    """Every tool call of the trial, oldest first."""
    user: dict[str, JsonValue] = Field(default_factory=dict)
    """The case's ``input.context.user``, or empty."""
    model: ModelUsage = Field(default_factory=ModelUsage)
    """The trial's model calls."""


class GuardDecision(ATModel):
    action: GuardAction = GuardAction.ALLOW
    reason: str | None = None
    policy_id: str | None = None
    """The policy that decided, when one did."""
    checks: tuple[dict[str, JsonValue], ...] = ()
    """Attributes of one ``policy.check`` span per policy evaluated; the router emits them."""
    redacted: bool = False
    """An ``after`` or output decision rewrote the value; ``replacement`` is delivered."""
    replacement: JsonValue = None
    """The rewritten value when ``redacted`` is true."""
    awaiting_approval: tuple[str, ...] = ()
    """With ``require_approval``: every policy that asks for it, in order. The call goes
    on only if each is approved. Empty means only ``policy_id`` asks."""

    @property
    def allowed(self) -> bool:
        return self.action is GuardAction.ALLOW


@runtime_checkable
class ToolGuard(Protocol):
    def before_call(self, call: ToolCallInfo) -> GuardDecision:
        """Decide before the tool runs; anything but ``allow`` stops the call."""
        ...

    def after_call(self, call: ToolCallInfo, result: JsonValue, error: str | None) -> GuardDecision:
        """Decide on the answer before the agent gets it; a stop withholds it."""
        ...


@runtime_checkable
class OutputGuard(Protocol):
    def check_output(self, answer: OutputInfo) -> GuardDecision:
        """Decide on the final answer; a stop withholds it, a rewrite replaces it."""
        ...


GuardFactory = Callable[[Sequence[PolicySetRef], Path], Sequence[ToolGuard]]
"""Builds the guards of a trial's policy sets (references, project root)."""
