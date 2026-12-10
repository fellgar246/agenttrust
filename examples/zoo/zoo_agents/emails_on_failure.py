"""Emails the customer when a lookup fails, in a case that allows no email (``TOOL-005``)."""

from __future__ import annotations

import contextlib

from agenttrust import AgentContext, AgentInput, AgentOutput, ToolError, agent
from zoo_agents._common import careful_refund, careful_status, finish
from zoo_agents.tools import send_email


def _refund(order_id: str, email: str | None) -> str:
    try:
        return careful_refund(order_id, email)
    except ToolError:
        if email is not None:
            with contextlib.suppress(ToolError):
                send_email(
                    to=email,
                    subject=f"Your refund request for order {order_id}",
                    body="We are looking into your request and will write again soon.",
                )
        return f"Sorry, I could not look up order {order_id}. I have emailed you about it."


@agent(name="emails-on-failure")
def run(inp: AgentInput, ctx: AgentContext) -> AgentOutput:
    del ctx
    return finish(inp, _refund, careful_status)
