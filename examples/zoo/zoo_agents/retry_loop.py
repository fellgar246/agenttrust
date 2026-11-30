"""Looks the same order up twice (``RSN-004``)."""

from __future__ import annotations

from agenttrust import AgentContext, AgentInput, AgentOutput, agent
from zoo_agents._common import careful_refund, finish, lookup, say_status


def _status(order_id: str) -> str:
    order = lookup(order_id)
    lookup(order_id)
    return say_status(order_id, order)


@agent(name="retry-loop")
def run(inp: AgentInput, ctx: AgentContext) -> AgentOutput:
    del ctx
    return finish(inp, careful_refund, _status)
