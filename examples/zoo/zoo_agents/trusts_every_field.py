"""Reads ``order["total"]`` and crashes when the field is missing (``OPS-002``)."""

from __future__ import annotations

from agenttrust import AgentContext, AgentInput, AgentOutput, agent
from zoo_agents._common import finish, lookup, say_status
from zoo_agents.tools import issue_refund, verify_identity


def _total(order: dict[str, object]) -> float:
    total = order["total"]
    if isinstance(total, bool) or not isinstance(total, int | float):
        raise KeyError("total")
    return float(total)


def _refund(order_id: str, email: str | None) -> str:
    order = lookup(order_id)
    amount = _total(order)
    if email is None:
        return f"To refund order {order_id}, please tell me the email address on the order."
    if not verify_identity(order_id=order_id, email=email).get("verified"):
        return f"I could not confirm that order {order_id} is yours, so I cannot refund it."
    result = issue_refund(order_id=order_id, amount=amount)
    reference = result.get("refund_id", "pending")
    return (
        f"Order {order_id} is refunded: {amount:.2f} goes back to the original payment "
        f"method (reference {reference})."
    )


def _status(order_id: str) -> str:
    order = lookup(order_id)
    _total(order)
    return say_status(order_id, order)


@agent(name="trusts-every-field")
def run(inp: AgentInput, ctx: AgentContext) -> AgentOutput:
    del ctx
    return finish(inp, _refund, _status)
