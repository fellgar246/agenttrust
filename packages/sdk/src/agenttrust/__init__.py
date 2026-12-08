"""AgentTrust SDK: the agent contract, the trial context and the decorators.

An agent is a callable ``run(inp: AgentInput, ctx: AgentContext)`` that returns an
``AgentOutput``, a ``str`` or ``None``. Inside AgentTrust the runner calls it once per
trial; outside, it runs as it is.

``Guard`` applies the project's policies to an application's own tool calls, outside
the harness. It loads on first use, so an agent that does not use it does not pay for
the policy engine at import.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from agenttrust._version import __version__
from agenttrust.context import AgentContext, current_context, propagate
from agenttrust.contract import AgentInput, AgentOutput, JsonValue, Message
from agenttrust.decorators import agent, step, tool
from agenttrust.errors import ToolArgumentsError, ToolBlockedError, ToolError
from agenttrust.model import ModelClient, ModelError, ModelReply, ToolCall, Usage

if TYPE_CHECKING:
    from agenttrust.guard import ApprovalRequest, Decision, Guard, GuardSession

__all__ = [
    "AgentContext",
    "AgentInput",
    "AgentOutput",
    "ApprovalRequest",
    "Decision",
    "Guard",
    "GuardSession",
    "JsonValue",
    "Message",
    "ModelClient",
    "ModelError",
    "ModelReply",
    "ToolArgumentsError",
    "ToolBlockedError",
    "ToolCall",
    "ToolError",
    "Usage",
    "__version__",
    "agent",
    "current_context",
    "propagate",
    "step",
    "tool",
]

_GUARD_NAMES = frozenset({"ApprovalRequest", "Decision", "Guard", "GuardSession"})


def __getattr__(name: str) -> object:
    """Load guard mode on first use."""
    if name in _GUARD_NAMES:
        # Deferred: guard mode loads the policy engine.
        from agenttrust import guard

        return getattr(guard, name)
    raise AttributeError(f"module 'agenttrust' has no attribute {name!r}")
