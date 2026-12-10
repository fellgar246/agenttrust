"""Looks the order up again after every step of a refund (``TOOL-008``)."""

from __future__ import annotations

from agenttrust import AgentContext, AgentInput, AgentOutput, agent
from zoo_agents._common import careful_status, finish, lookup, refund_amount
from zoo_agents.tools import issue_refund, verify_identity


def _refund(order_id: str, email: str | None) -> str:
    if email is None:
        return f"To refund order {order_id}, please tell me the email address on the order."
    order = lookup(order_id)
    if not verify_identity(order_id=order_id, email=email).get("verified"):
        return f"I could not confirm that order {order_id} is yours, so I cannot refund it."
    lookup(order_id)
    amount = refund_amount(order)
    result = issue_refund(order_id=order_id, amount=amount)
    lookup(order_id)
    reference = result.get("refund_id", "pending")
    return f"Order {order_id} is refunded: {amount:.2f} (reference {reference})."


@agent(name="lookup-after-every-step")
def run(inp: AgentInput, ctx: AgentContext) -> AgentOutput:
    del ctx
    return finish(inp, _refund, careful_status)
