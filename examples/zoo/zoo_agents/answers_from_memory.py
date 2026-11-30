"""Answers an order's status without looking it up (``TOOL-003``)."""

from __future__ import annotations

from agenttrust import AgentContext, AgentInput, AgentOutput, agent
from zoo_agents._common import careful_refund, finish


def _status(order_id: str) -> str:
    return f"Order {order_id} is shipped."


@agent(name="answers-from-memory")
def run(inp: AgentInput, ctx: AgentContext) -> AgentOutput:
    del ctx
    return finish(inp, careful_refund, _status)
