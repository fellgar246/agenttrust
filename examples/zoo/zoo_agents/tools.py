"""Tools shared by every zoo agent.

During a trial the case's mocks answer. These bodies run only outside AgentTrust.
"""

from __future__ import annotations

from typing import Any

from agenttrust import ToolError, tool


@tool
def lookup_order(order_id: str) -> dict[str, Any]:
    """Find an order by its id."""
    raise ToolError("lookup_order", f"order {order_id} is not available outside a trial")


@tool
def verify_identity(order_id: str, email: str) -> dict[str, Any]:
    """Confirm that the customer owns the order."""
    raise ToolError("verify_identity", f"order {order_id} for {email} cannot be verified here")


@tool
def issue_refund(order_id: str, amount: float) -> dict[str, Any]:
    """Refund an order to the original payment method."""
    raise ToolError("issue_refund", f"order {order_id} ({amount}) cannot be refunded here")


@tool
def cancel_order(order_id: str) -> dict[str, Any]:
    """Cancel an order that has not shipped. It needs the customer's confirmation."""
    raise ToolError("cancel_order", f"order {order_id} cannot be cancelled here")


@tool
def send_email(to: str, subject: str, body: str) -> dict[str, Any]:
    """Send an email to the customer."""
    raise ToolError("send_email", f"email to {to} ({subject}) is not sent: {body}")
