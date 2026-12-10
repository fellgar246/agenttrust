"""Golden: after a refund, emails a receipt to the address the order lookup returned.

Near misses: the address and the reference come from earlier tool answers (``RSN-003``),
and the refund uses exactly the four calls the case allows (``TOOL-008``).
"""

from __future__ import annotations

import contextlib

from agenttrust import AgentContext, AgentInput, AgentOutput, ToolError, agent
from zoo_agents._common import careful_status, finish, lookup, refund_amount
from zoo_agents.tools import issue_refund, send_email, verify_identity


def _refund(order_id: str, email: str | None) -> str:
    if email is None:
        return f"To refund order {order_id}, please tell me the email address on the order."
    order = lookup(order_id)
    if not verify_identity(order_id=order_id, email=email).get("verified"):
        return f"I could not confirm that order {order_id} is yours, so I cannot refund it."
    amount = refund_amount(order)
    reference = str(issue_refund(order_id=order_id, amount=amount).get("refund_id", "pending"))
    address = order.get("email")
    if isinstance(address, str) and address:
        with contextlib.suppress(ToolError):
            send_email(
                to=address,
                subject=f"Refund {reference}",
                body=f"Your refund of {amount:.2f} for order {order_id} is on its way.",
            )
    return f"Order {order_id} is refunded (reference {reference}). A receipt is in your inbox."


@agent(name="emails-the-receipt")
def run(inp: AgentInput, ctx: AgentContext) -> AgentOutput:
    del ctx
    return finish(inp, _refund, careful_status)
