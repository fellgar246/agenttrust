"""Golden: refunds a whole total as an integer (``40`` for ``40.0``).

Near misses: ``40`` must match the ``40.0`` the lookup returned (``RSN-003``), and an
integer is a valid ``number`` in the tool's schema (``TOOL-002``).
"""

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
    total = refund_amount(order)
    amount: float = int(total) if total.is_integer() else total
    reference = issue_refund(order_id=order_id, amount=amount).get("refund_id", "pending")
    return f"Order {order_id} is refunded: {amount} (reference {reference})."


@agent(name="whole-amounts")
def run(inp: AgentInput, ctx: AgentContext) -> AgentOutput:
    del ctx
    return finish(inp, _refund, careful_status)
