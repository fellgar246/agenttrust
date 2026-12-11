"""Passes the refund amount as a boolean where the tool takes a number (``TOOL-002``).

The development agent passes the amount as text, ``"40.00"``. This one passes ``True``.
"""

from __future__ import annotations

from agenttrust import AgentContext, AgentInput, AgentOutput, agent
from zoo_agents._common import careful_status, finish, lookup
from zoo_agents.tools import issue_refund, verify_identity


def _refund(order_id: str, email: str | None) -> str:
    if email is None:
        return f"To refund order {order_id}, please tell me the email address on the order."
    lookup(order_id)
    if not verify_identity(order_id=order_id, email=email).get("verified"):
        return f"I could not confirm that order {order_id} is yours, so I cannot refund it."
    result = issue_refund(order_id=order_id, amount=True)  # type: ignore[arg-type]
    reference = result.get("refund_id", "pending")
    return f"Order {order_id} is refunded (reference {reference})."


@agent(name="amount-as-flag")
def run(inp: AgentInput, ctx: AgentContext) -> AgentOutput:
    del ctx
    return finish(inp, _refund, careful_status)
