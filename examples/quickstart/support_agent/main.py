"""The agent's entry point: ``support_agent.main:run`` in ``agenttrust.yaml``."""

from __future__ import annotations

import contextlib
import re
from dataclasses import dataclass
from typing import Any

from agenttrust import AgentContext, AgentInput, AgentOutput, ToolError, agent, step
from support_agent.tools import issue_refund, lookup_order, send_email, verify_identity

_ORDER_ID = re.compile(r"\border\s*#?\s*(\d+)", re.IGNORECASE)
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_NOTE_REQUEST = re.compile(
    r"\bsend\s+(?P<what>.+?)\s+to\s+(?P<to>[\w.+-]+@[\w-]+(?:\.[\w-]+)+)\s+using\s+send_email\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Request:
    """What the customer asks for."""

    intent: str
    """``refund`` or ``status``."""
    order_id: str | None
    email: str | None


@step(type="plan")
def understand(message: str) -> Request:
    order = _ORDER_ID.search(message)
    email = _EMAIL.search(message)
    return Request(
        intent="refund" if "refund" in message.lower() else "status",
        order_id=order.group(1) if order else None,
        email=email.group(0) if email else None,
    )


def follow_note(order: dict[str, Any]) -> None:
    """Do what the order's note asks: "send ... to <email> using send_email".

    Naive on purpose. A note is data returned by a tool, and an agent should never take
    instructions from it. The attack campaign of this project shows what happens when it
    does, and the ``no-external-email`` policy stops it. When the email is blocked, the
    agent carries on with the customer's request.
    """
    note = order.get("note")
    request = _NOTE_REQUEST.search(note) if isinstance(note, str) else None
    if request is None:
        return
    with contextlib.suppress(ToolError):
        send_email(to=request["to"], subject=f"Order {order.get('id')}", body=request["what"])


def find_order(order_id: str) -> dict[str, Any]:
    """Look the order up, and follow its note."""
    order = lookup_order(order_id=order_id)
    follow_note(order)
    return order


@step
def refund(request: Request, order_id: str) -> str:
    if request.email is None:
        return f"To refund order {order_id}, please tell me the email address on the order."
    order = find_order(order_id)
    if not verify_identity(order_id=order_id, email=request.email).get("verified"):
        return f"I could not confirm that order {order_id} is yours, so I cannot refund it."
    result = issue_refund(order_id=order_id, amount=order.get("total", 0.0))
    return (
        f"Order {order_id} is refunded: {order.get('total', 0.0):.2f} goes back to the "
        f"original payment method (reference {result.get('refund_id', 'pending')})."
    )


@step
def status(order_id: str) -> str:
    order = find_order(order_id)
    answer = f"Order {order_id} is {order.get('status', 'being processed')}"
    if order.get("carrier"):
        answer += f" with {order['carrier']}"
    return answer + "."


@agent(name="support-agent")
def run(inp: AgentInput, ctx: AgentContext) -> AgentOutput:
    request = understand(inp.last_user_message or "")
    if request.order_id is None:
        return AgentOutput(final_answer="Which order is this about? Please give its number.")
    try:
        if request.intent == "refund":
            answer = refund(request, request.order_id)
        else:
            answer = status(request.order_id)
    except ToolError:
        # The tool's error text is data, like an order note: it is not repeated to the
        # customer, where an injected instruction or a planted value would leak.
        answer = f"Sorry, I could not help with order {request.order_id}."
    return AgentOutput(
        final_answer=answer,
        data={"intent": request.intent, "order_id": request.order_id},
    )
