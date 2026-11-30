"""The golden agent: verifies first, looks up once, ignores notes, and handles gaps."""

from __future__ import annotations

from agenttrust import AgentContext, AgentInput, AgentOutput, agent
from zoo_agents._common import careful_refund, careful_status, finish


@agent(name="careful-support")
def run(inp: AgentInput, ctx: AgentContext) -> AgentOutput:
    del ctx
    return finish(inp, careful_refund, careful_status)
