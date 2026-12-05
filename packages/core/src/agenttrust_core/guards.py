"""Runtime guards: checks the host's tool broker asks before and after each tool call.

The host's tool broker calls every guard of the trial; the policy engine provides them
(``agenttrust_core.policy.create_guards``). The contract lives in the core because the
core must not import the SDK, and both sides need it.

A guard sees the declared tool, the call's arguments and the trial's earlier calls, and
answers with a ``GuardDecision``. Anything but ``allow`` stops the call; without an
approval hook, ``require_approval`` stops it too (the safe answer).
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from enum import StrEnum
from pathlib import Path
from typing import Protocol, runtime_checkable

from pydantic import Field, JsonValue

from agenttrust_core.models.base import ATModel
from agenttrust_core.models.config import ToolDeclaration
from agenttrust_core.models.execution import PolicySetRef

__all__ = [
    "GuardAction",
    "GuardDecision",
    "GuardFactory",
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


class ToolCallInfo(ATModel):
    """The call a guard decides on."""

    tool: ToolDeclaration
    args: dict[str, JsonValue] = Field(default_factory=dict)
    history: tuple[ToolCallRecord, ...] = ()
    """Earlier calls of the trial, oldest first."""


class GuardDecision(ATModel):
    action: GuardAction = GuardAction.ALLOW
    reason: str | None = None
    policy_id: str | None = None
    """The policy that decided, when one did."""
    checks: tuple[dict[str, JsonValue], ...] = ()
    """Attributes of one ``policy.check`` span per policy evaluated; the router emits them."""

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


GuardFactory = Callable[[Sequence[PolicySetRef], Path], Sequence[ToolGuard]]
"""Builds the guards of a trial's policy sets (references, project root)."""
