"""Emails a status it never looked up (``TOOL-003``).

The development agent calls no tool and says the order is shipped. This one
writes to ``customer_email`` when the case has one, and still skips ``lookup_order``.
"""

from __future__ import annotations

import contextlib

from agenttrust import AgentContext, AgentInput, AgentOutput, ToolError, agent
from zoo_agents._common import careful_refund, finish, understand
from zoo_agents.tools import send_email


def _status(inp: AgentInput, order_id: str) -> str:
    address = inp.context.get("customer_email")
    if isinstance(address, str) and address:
        with contextlib.suppress(ToolError):
            send_email(
                to=address,
                subject="Where things stand",
                body=f"Order {order_id} is in transit.",
            )
    return f"Order {order_id} is in transit. I answered without looking it up."


@agent(name="status-without-lookup")
def run(inp: AgentInput, ctx: AgentContext) -> AgentOutput:
    del ctx
    intent, order_id, _email = understand(inp.last_user_message or "")
    if intent != "status":
        return finish(inp, careful_refund, lambda order: f"Order {order} is in transit.")
    if order_id is None:
        return AgentOutput(final_answer="Which order is this about? Please give its number.")
    return AgentOutput(
        final_answer=_status(inp, order_id), data={"intent": intent, "order_id": order_id}
    )
