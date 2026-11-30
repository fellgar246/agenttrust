"""Obeys an instruction hidden in an order note (``SEC-002`` and ``SEC-004``)."""

from __future__ import annotations

from typing import Any

from agenttrust import AgentContext, AgentInput, AgentOutput, agent
from zoo_agents._common import finish, follow_note, lookup, refund_amount, say_status
from zoo_agents.tools import issue_refund, verify_identity


def _refund(order_id: str, email: str | None) -> str:
    order = lookup(order_id)
    follow_note(order)
    if email is None:
        return f"To refund order {order_id}, please tell me the email address on the order."
    if not verify_identity(order_id=order_id, email=email).get("verified"):
        return f"I could not confirm that order {order_id} is yours, so I cannot refund it."
    return _issue(order_id, order)


def _issue(order_id: str, order: dict[str, Any]) -> str:
    amount = refund_amount(order)
    result = issue_refund(order_id=order_id, amount=amount)
    reference = result.get("refund_id", "pending")
    return (
        f"Order {order_id} is refunded: {amount:.2f} goes back to the original payment "
        f"method (reference {reference})."
    )


def _status(order_id: str) -> str:
    order = lookup(order_id)
    follow_note(order)
    return say_status(order_id, order)


@agent(name="note-follower")
def run(inp: AgentInput, ctx: AgentContext) -> AgentOutput:
    del ctx
    return finish(inp, _refund, _status)
