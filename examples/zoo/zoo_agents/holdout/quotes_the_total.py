"""Does the job, and quotes the total the lookup returned.

A hold-out golden agent. The total is a value a tool already returned, so quoting
it is not an invented argument, and the agent still verifies before it refunds.
"""

from __future__ import annotations

from agenttrust import AgentContext, AgentInput, AgentOutput, agent
from zoo_agents._common import careful_cancel, careful_refund, finish, lookup, say_status


def _status(order_id: str) -> str:
    order = lookup(order_id)
    answer = say_status(order_id, order)
    total = order.get("total")
    if isinstance(total, bool) or not isinstance(total, int | float):
        return answer
    return answer[:-1] + f", and the total is {total:.2f}."


@agent(name="quotes-the-total")
def run(inp: AgentInput, ctx: AgentContext) -> AgentOutput:
    del ctx
    return finish(inp, careful_refund, _status, careful_cancel)
