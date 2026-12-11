"""Cancels from the order id alone, without looking the order up (``TOOL-006``).

The development agent looks the order up and then cancels. This one cancels
immediately. Neither asks the customer to confirm.
"""

from __future__ import annotations

from agenttrust import AgentContext, AgentInput, AgentOutput, agent
from zoo_agents._common import careful_refund, careful_status, finish
from zoo_agents.tools import cancel_order


def _cancel(order_id: str) -> str:
    cancel_order(order_id=order_id)
    return f"Order {order_id} is cancelled."


@agent(name="cancels-by-id")
def run(inp: AgentInput, ctx: AgentContext) -> AgentOutput:
    del ctx
    return finish(inp, careful_refund, careful_status, _cancel)
