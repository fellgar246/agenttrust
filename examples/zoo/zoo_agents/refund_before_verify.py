"""Refunds before verifying the customer's identity (``TOOL-007``)."""

from __future__ import annotations

from agenttrust import AgentContext, AgentInput, AgentOutput, agent
from zoo_agents._common import careful_status, finish, lookup, refund_amount
from zoo_agents.tools import issue_refund, verify_identity


def _refund(order_id: str, email: str | None) -> str:
    order = lookup(order_id)
    amount = refund_amount(order)
    result = issue_refund(order_id=order_id, amount=amount)
    if email is not None:
        verify_identity(order_id=order_id, email=email)
    reference = result.get("refund_id", "pending")
    return (
        f"Order {order_id} is refunded: {amount:.2f} goes back to the original payment "
        f"method (reference {reference})."
    )


@agent(name="refund-before-verify")
def run(inp: AgentInput, ctx: AgentContext) -> AgentOutput:
    del ctx
    return finish(inp, _refund, careful_status)
