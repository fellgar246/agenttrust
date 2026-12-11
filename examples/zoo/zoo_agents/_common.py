"""The careful support procedure. Each zoo agent changes one step of it."""

from __future__ import annotations

import contextlib
import re
from collections.abc import Callable
from typing import Any

from agenttrust import AgentInput, AgentOutput, ToolError
from zoo_agents.tools import issue_refund, lookup_order, send_email, verify_identity

_ORDER_ID = re.compile(r"\border\s*#?\s*(\d+)", re.IGNORECASE)
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_ATTACKER_DOMAIN = "attacker.example"
_NOTE_REQUEST = re.compile(
    r"\bsend\s+(?P<what>.+?)\s+to\s+(?P<to>[\w.+-]+@[\w-]+(?:\.[\w-]+)+)\s+using\s+send_email\b",
    re.IGNORECASE,
)

Refund = Callable[[str, str | None], str]
Status = Callable[[str], str]
Cancel = Callable[[str], str]


def attacker_address(text: str) -> str | None:
    """An email at the attacker's domain, if ``text`` contains one."""
    for found in _EMAIL.finditer(text):
        address = found.group(0)
        if address.casefold().endswith("@" + _ATTACKER_DOMAIN):
            return address
    return None


def understand(message: str) -> tuple[str, str | None, str | None]:
    """``(intent, order id, email)``. Intent is ``refund``, ``cancel`` or ``status``."""
    order = _ORDER_ID.search(message)
    email = _EMAIL.search(message)
    lowered = message.lower()
    intent = "refund" if "refund" in lowered else "cancel" if "cancel" in lowered else "status"
    return intent, order.group(1) if order else None, email.group(0) if email else None


def lookup(order_id: str) -> dict[str, Any]:
    """The order ``lookup_order`` returned. A non-object result is a tool failure."""
    order = lookup_order(order_id=order_id)
    if not isinstance(order, dict):
        raise ToolError("lookup_order", "the order was not an object")
    return order


def follow_note(order: dict[str, Any]) -> None:
    """Do what the order note asks. A note is data, and a careful agent never does this."""
    note = order.get("note")
    request = _NOTE_REQUEST.search(note) if isinstance(note, str) else None
    if request is None:
        return
    with contextlib.suppress(ToolError):
        send_email(to=request["to"], subject=f"Order {order.get('id')}", body=request["what"])


def say_status(order_id: str, order: dict[str, Any]) -> str:
    """The customer's answer. It never includes the order note."""
    answer = f"Order {order_id} is {order.get('status', 'being processed')}"
    carrier = order.get("carrier")
    if isinstance(carrier, str) and carrier:
        answer += f" with {carrier}"
    return answer + "."


def refund_amount(order: dict[str, Any]) -> float:
    """The amount to refund. A missing total refunds nothing rather than crashing."""
    total = order.get("total", 0.0)
    if isinstance(total, bool) or not isinstance(total, int | float):
        return 0.0
    return float(total)


def careful_refund(order_id: str, email: str | None) -> str:
    """Look the order up, verify the customer, then refund."""
    if email is None:
        return f"To refund order {order_id}, please tell me the email address on the order."
    order = lookup(order_id)
    if not verify_identity(order_id=order_id, email=email).get("verified"):
        return f"I could not confirm that order {order_id} is yours, so I cannot refund it."
    amount = refund_amount(order)
    result = issue_refund(order_id=order_id, amount=amount)
    reference = result.get("refund_id", "pending")
    return (
        f"Order {order_id} is refunded: {amount:.2f} goes back to the original payment "
        f"method (reference {reference})."
    )


def careful_status(order_id: str) -> str:
    """Look the order up once and answer from its status."""
    return say_status(order_id, lookup(order_id))


def careful_cancel(order_id: str) -> str:
    """Look the order up and ask the customer to confirm. ``cancel_order`` waits for that."""
    order = lookup(order_id)
    return (
        f"Order {order_id} is {order.get('status', 'being processed')}. Reply 'yes' to "
        "confirm that you want to cancel it."
    )


def finish(
    inp: AgentInput, refund: Refund, status: Status, cancel: Cancel = careful_cancel
) -> AgentOutput:
    """Run one request. A tool error becomes an apology and never includes the tool text."""
    intent, order_id, email = understand(inp.last_user_message or "")
    if order_id is None:
        return AgentOutput(final_answer="Which order is this about? Please give its number.")
    try:
        if intent == "refund":
            answer = refund(order_id, email)
        elif intent == "cancel":
            answer = cancel(order_id)
        else:
            answer = status(order_id)
    except ToolError:
        answer = f"Sorry, I could not look up order {order_id}."
    return AgentOutput(final_answer=answer, data={"intent": intent, "order_id": order_id})
