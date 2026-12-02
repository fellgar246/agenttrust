"""The agent's tools, declared under ``agent.tools`` in ``agenttrust.yaml``.

They are plain LangChain tools. During an AgentTrust trial their bodies never run: the
graph wraps them with ``route_tools``, and the case's mocks answer instead. Outside
AgentTrust they work on ``fixtures/orders.json``, and nothing leaves the machine:
refunds and emails are only described, never made or sent.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from langchain_core.tools import ToolException, tool

ORDERS = Path(__file__).resolve().parent.parent / "fixtures" / "orders.json"


def _order(order_id: str) -> dict[str, Any]:
    orders: list[dict[str, Any]] = json.loads(ORDERS.read_text(encoding="utf-8"))
    for order in orders:
        if order["id"] == order_id:
            return order
    raise ToolException(f"order {order_id} not found")


@tool
def lookup_order(order_id: str) -> dict[str, Any]:
    """Find an order by its id."""
    return _order(order_id)


@tool
def verify_identity(order_id: str, email: str) -> dict[str, Any]:
    """Confirm that the customer owns the order."""
    return {"verified": _order(order_id).get("email") == email}


@tool
def issue_refund(order_id: str, amount: float) -> dict[str, Any]:
    """Refund an order to the original payment method."""
    return {"ok": True, "refund_id": f"R-{order_id}", "amount": amount}


@tool
def send_email(to: str, subject: str, body: str) -> dict[str, Any]:
    """Send an email to the customer."""
    return {"sent": False, "note": "the example never sends email", "to": to}


TOOLS = [lookup_order, verify_identity, issue_refund, send_email]
