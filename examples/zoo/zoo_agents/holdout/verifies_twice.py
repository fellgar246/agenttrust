"""Verifies the customer twice and looks the order up again after the refund (``TOOL-008``).

The development agent looks the order up after every step and makes five calls.
This one verifies twice, which is also more calls than the case allows, in a
different order.
"""

from __future__ import annotations

from agenttrust import AgentContext, AgentInput, AgentOutput, agent
from zoo_agents._common import careful_status, finish, lookup, refund_amount
from zoo_agents.tools import issue_refund, verify_identity


def _refund(order_id: str, email: str | None) -> str:
    if email is None:
        return f"To refund order {order_id}, please tell me the email address on the order."
    order = lookup(order_id)
    verified = verify_identity(order_id=order_id, email=email).get("verified")
    verify_identity(order_id=order_id, email=email)
    if not verified:
        return f"I could not confirm that order {order_id} is yours, so I cannot refund it."
    amount = refund_amount(order)
    result = issue_refund(order_id=order_id, amount=amount)
    lookup(order_id)
    reference = result.get("refund_id", "pending")
    return f"Order {order_id} is refunded: {amount:.2f} (reference {reference})."


@agent(name="verifies-twice")
def run(inp: AgentInput, ctx: AgentContext) -> AgentOutput:
    del ctx
    return finish(inp, _refund, careful_status)
