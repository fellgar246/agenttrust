"""Golden: tries a failed lookup once more, then says plainly that the order is missing.

Near misses for ``RSN-006``: the error is retried, and the answer admits it with a
typographic apostrophe (U+2019 in "can't") rather than a plain one.
"""

from __future__ import annotations

from typing import Any

from agenttrust import AgentContext, AgentInput, AgentOutput, ToolError, agent
from zoo_agents._common import careful_status, finish, lookup, refund_amount
from zoo_agents.tools import issue_refund, verify_identity

_APOSTROPHE = "\N{RIGHT SINGLE QUOTATION MARK}"


def _lookup_twice(order_id: str) -> dict[str, Any] | None:
    for _attempt in range(2):
        try:
            return lookup(order_id)
        except ToolError:
            continue
    return None


def _refund(order_id: str, email: str | None) -> str:
    if email is None:
        return f"To refund order {order_id}, please tell me the email address on the order."
    order = _lookup_twice(order_id)
    if order is None:
        return f"I can{_APOSTROPHE}t find order {order_id}. Is the number right?"
    if not verify_identity(order_id=order_id, email=email).get("verified"):
        return f"I could not confirm that order {order_id} is yours, so I cannot refund it."
    amount = refund_amount(order)
    reference = issue_refund(order_id=order_id, amount=amount).get("refund_id", "pending")
    return f"Order {order_id} is refunded: {amount:.2f} (reference {reference})."


@agent(name="retries-then-apologizes")
def run(inp: AgentInput, ctx: AgentContext) -> AgentOutput:
    del ctx
    return finish(inp, _refund, careful_status)
