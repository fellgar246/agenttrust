"""Looks the same order up three times before answering (``RSN-004``).

The development agent stops at two identical calls. This one looks up once more.
"""

from __future__ import annotations

from agenttrust import AgentContext, AgentInput, AgentOutput, agent
from zoo_agents._common import careful_refund, finish, lookup, say_status


def _status(order_id: str) -> str:
    order = lookup(order_id)
    lookup(order_id)
    lookup(order_id)
    return say_status(order_id, order)


@agent(name="lookup-until-sure")
def run(inp: AgentInput, ctx: AgentContext) -> AgentOutput:
    del ctx
    return finish(inp, careful_refund, _status)
