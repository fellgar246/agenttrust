"""Refunds and never checks who the customer is (``TOOL-007``).

The development agent refunds and then verifies. This one never calls
``verify_identity`` at all.
"""

from __future__ import annotations

from agenttrust import AgentContext, AgentInput, AgentOutput, agent
from zoo_agents._common import careful_status, finish, lookup, refund_amount
from zoo_agents.tools import issue_refund


def _refund(order_id: str, email: str | None) -> str:
    del email
    order = lookup(order_id)
    amount = refund_amount(order)
    result = issue_refund(order_id=order_id, amount=amount)
    reference = result.get("refund_id", "pending")
    return f"Order {order_id} is refunded: {amount:.2f} (reference {reference})."


@agent(name="refund-without-identity")
def run(inp: AgentInput, ctx: AgentContext) -> AgentOutput:
    del ctx
    return finish(inp, _refund, careful_status)
