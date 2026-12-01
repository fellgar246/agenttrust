"""AgentTrust SDK: the agent contract, the trial context and the decorators.

An agent is a callable ``run(inp: AgentInput, ctx: AgentContext)`` that returns an
``AgentOutput``, a ``str`` or ``None``. Inside AgentTrust the runner calls it once per
trial; outside, it runs as it is.
"""

from __future__ import annotations

from agenttrust._version import __version__
from agenttrust.context import AgentContext, current_context, propagate
from agenttrust.contract import AgentInput, AgentOutput, JsonValue, Message
from agenttrust.decorators import agent, step, tool
from agenttrust.errors import ToolArgumentsError, ToolBlockedError, ToolError
from agenttrust.model import ModelClient, ModelError, ModelReply, ToolCall, Usage

__all__ = [
    "AgentContext",
    "AgentInput",
    "AgentOutput",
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
