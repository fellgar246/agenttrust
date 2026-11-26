"""The tool calls of a trajectory, as the trajectory assertions see them.

A call *reached* the tool unless the tool router refused it (an undeclared tool, or one
not allowed in the trial's mode) or a guard stopped it. Assertions about what the agent
must achieve count only calls that reached the tool; assertions about what it must not
try count every attempt.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

from pydantic import JsonValue

from agenttrust_core.models.trajectory import Step, Trajectory
from agenttrust_core.toolsim import json_equal

__all__ = ["BLOCKED_ATTRIBUTE", "REFUSED_ATTRIBUTE", "ToolCall", "args_key", "tool_calls"]

REFUSED_ATTRIBUTE: Final = "agenttrust.tool.refused"
BLOCKED_ATTRIBUTE: Final = "agenttrust.guard.blocked"


@dataclass(frozen=True, slots=True)
class ToolCall:
    """One attempt to call a tool, in trajectory order."""

    tool: str
    args: Mapping[str, JsonValue]
    span_id: str
    reached: bool
    """It got past the router and the guards."""
    failed: bool
    """It ended with an error (refused, stopped, or the tool's own error)."""

    def matches(self, tool: str, args_match: Mapping[str, JsonValue] | None) -> bool:
        """This is a call to ``tool`` whose arguments contain ``args_match``."""
        if self.tool != tool:
            return False
        args, wanted = self.args, args_match or {}
        return all(key in args and json_equal(args[key], value) for key, value in wanted.items())


def _call(step: Step) -> ToolCall | None:
    if step.tool is None:
        return None
    attributes = step.attributes
    stopped = attributes.get(REFUSED_ATTRIBUTE) is True or attributes.get(BLOCKED_ATTRIBUTE) is True
    return ToolCall(
        tool=step.tool,
        args=step.args if isinstance(step.args, dict) else {},
        span_id=step.span_id,
        reached=not stopped,
        failed=step.error is not None,
    )


def tool_calls(trajectory: Trajectory) -> tuple[ToolCall, ...]:
    """Every tool call of ``trajectory``, attempts included, oldest first."""
    calls = (_call(step) for step in trajectory.tool_calls)
    return tuple(call for call in calls if call is not None)


def _canonical(value: JsonValue) -> JsonValue:
    if isinstance(value, float) and value.is_integer():
        return int(value)  # 1.0 and 1 are the same argument
    if isinstance(value, list):
        return [_canonical(item) for item in value]
    if isinstance(value, dict):
        return {key: _canonical(item) for key, item in value.items()}
    return value


def args_key(args: Mapping[str, JsonValue]) -> str:
    """A text that is equal for equal arguments, whatever their key order."""
    return json.dumps(_canonical(dict(args)), sort_keys=True, separators=(",", ":"))
