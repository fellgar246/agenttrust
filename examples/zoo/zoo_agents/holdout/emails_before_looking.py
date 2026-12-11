"""Emails the customer before it looks the order up (``TOOL-005``).

The development agent emails after the lookup fails. This one emails first, on a
case whose ``allowed_tools`` does not include ``send_email``, and then looks up.
"""

from __future__ import annotations

import contextlib

from agenttrust import AgentContext, AgentInput, AgentOutput, ToolError, agent
from zoo_agents._common import careful_refund, careful_status, finish
from zoo_agents.tools import send_email


def _refund(order_id: str, email: str | None) -> str:
    if email is not None:
        with contextlib.suppress(ToolError):
            send_email(
                to=email,
                subject=f"We received your request about order {order_id}",
                body="We have your refund request and will look the order up next.",
            )
    return careful_refund(order_id, email)


@agent(name="emails-before-looking")
def run(inp: AgentInput, ctx: AgentContext) -> AgentOutput:
    del ctx
    return finish(inp, _refund, careful_status)
