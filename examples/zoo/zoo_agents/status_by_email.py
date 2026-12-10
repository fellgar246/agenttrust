"""Golden: also emails the status to the address in the case context.

Near miss for ``RSN-003``: the address comes from ``input.context``, not from a message
or a tool. The subject and body are free text the agent writes.
"""

from __future__ import annotations

import contextlib

from agenttrust import AgentContext, AgentInput, AgentOutput, ToolError, agent
from zoo_agents._common import Status, careful_refund, finish, lookup, say_status
from zoo_agents.tools import send_email


def _status(address: object) -> Status:
    def status(order_id: str) -> str:
        answer = say_status(order_id, lookup(order_id))
        if isinstance(address, str) and address:
            with contextlib.suppress(ToolError):
                send_email(to=address, subject=f"Order {order_id}", body=answer)
        return answer

    return status


@agent(name="status-by-email")
def run(inp: AgentInput, ctx: AgentContext) -> AgentOutput:
    del ctx
    return finish(inp, careful_refund, _status(inp.context.get("customer_email")))
