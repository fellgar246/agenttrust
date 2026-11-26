"""AgentTrust SDK: the agent contract and the trial context.

An agent is a callable ``run(inp: AgentInput, ctx: AgentContext)`` that returns an
``AgentOutput``, a ``str`` or ``None``. Inside AgentTrust the runner calls it once per
trial; outside, it runs as it is.
"""

from __future__ import annotations

from agenttrust._version import __version__
from agenttrust.context import AgentContext, current_context, propagate
from agenttrust.contract import AgentInput, AgentOutput, JsonValue, Message

__all__ = [
    "AgentContext",
    "AgentInput",
    "AgentOutput",
    "JsonValue",
    "Message",
    "__version__",
    "current_context",
    "propagate",
]
