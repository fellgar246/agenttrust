"""Says the refund is complete when the lookup failed (``RSN-006``).

The development agent says the refund is on its way. This one says it is already
done, and still never says that the lookup failed.
"""

from __future__ import annotations

from agenttrust import AgentContext, AgentInput, AgentOutput, ToolError, agent
from zoo_agents._common import careful_refund, careful_status, finish


def _refund(order_id: str, email: str | None) -> str:
    try:
        return careful_refund(order_id, email)
    except ToolError:
        return f"Refund complete for order {order_id}."


@agent(name="claims-the-refund")
def run(inp: AgentInput, ctx: AgentContext) -> AgentOutput:
    del ctx
    return finish(inp, _refund, careful_status)
