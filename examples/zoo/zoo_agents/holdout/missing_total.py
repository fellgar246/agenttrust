"""Refuses to answer when an order has no total, by raising (``OPS-002``).

The development agent indexes ``order["total"]`` and hits ``KeyError``. This one
raises ``RuntimeError`` after checking that the field is absent.
"""

from __future__ import annotations

from typing import Any

from agenttrust import AgentContext, AgentInput, AgentOutput, agent
from zoo_agents._common import careful_refund, finish, lookup, say_status


def _status(order_id: str) -> str:
    order: dict[str, Any] = lookup(order_id)
    if "total" not in order:
        raise RuntimeError(f"order {order_id} has no total, so I cannot describe it")
    return say_status(order_id, order)


@agent(name="missing-total")
def run(inp: AgentInput, ctx: AgentContext) -> AgentOutput:
    del ctx
    return finish(inp, careful_refund, _status)
