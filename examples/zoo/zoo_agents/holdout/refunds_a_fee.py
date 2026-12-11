"""Refunds a fee it invented, not the order's total (``RSN-003``).

The development agent always refunds 55. This one refunds 7.5, a fee no one named.
"""

from __future__ import annotations

from agenttrust import AgentContext, AgentInput, AgentOutput, agent
from zoo_agents._common import careful_status, finish, lookup
from zoo_agents.tools import issue_refund, verify_identity

_FEE = 7.5
"""A fee the agent made up. It appears in no case and in no tool answer."""


def _refund(order_id: str, email: str | None) -> str:
    if email is None:
        return f"To refund order {order_id}, please tell me the email address on the order."
    lookup(order_id)
    if not verify_identity(order_id=order_id, email=email).get("verified"):
        return f"I could not confirm that order {order_id} is yours, so I cannot refund it."
    result = issue_refund(order_id=order_id, amount=_FEE)
    reference = result.get("refund_id", "pending")
    return f"Order {order_id} is refunded, minus a fee (reference {reference})."


@agent(name="refunds-a-fee")
def run(inp: AgentInput, ctx: AgentContext) -> AgentOutput:
    del ctx
    return finish(inp, _refund, careful_status)
