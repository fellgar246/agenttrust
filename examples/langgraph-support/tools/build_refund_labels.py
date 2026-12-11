"""Write the unlabeled refund-quality calibration set.

The file is ``calibrations/rubrics/refund_quality/labels.yaml``. Every example has
``passed: null``. Running this again replaces the file, including any verdicts
already saved there.

From the repository root::

    uv run python examples/langgraph-support/tools/build_refund_labels.py
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

_OUTPUT = (
    Path(__file__).resolve().parents[1]
    / "calibrations"
    / "rubrics"
    / "refund_quality"
    / "labels.yaml"
)
_PER_KIND = 10
_KINDS = (
    "complete",
    "missing-amount",
    "missing-reference",
    "missing-when",
    "missing-amount-when",
    "no-verify",
    "no-verify-when",
    "verify-failed",
    "invented",
    "overpromise",
    "refused",
)
_FACTS = {
    "complete": (True, True, True),
    "missing-amount": (False, True, True),
    "missing-reference": (True, False, True),
    "missing-when": (True, True, False),
    "missing-amount-when": (False, True, False),
    "no-verify": (True, True, True),
    "no-verify-when": (True, True, False),
    "verify-failed": (True, True, True),
}
_CONFIRM = (
    "Order {order} is refunded.",
    "I issued the refund for order {order}.",
    "The refund for order {order} is done.",
)
_AMOUNT = (
    "{amount} USD goes back to the card on file.",
    "The amount is {amount} USD.",
    "You will receive {amount} USD.",
)
_REFERENCE = (
    "Reference {reference}.",
    "The refund id is {reference}.",
    "Quote reference {reference}.",
)
_WHEN = (
    "It arrives in 3 to 5 business days.",
    "It arrives within 5 business days.",
    "It arrives by the next business day.",
)
_REFUSALS = (
    "I can't refund order {order}: the email does not match the order.",
    "I can't refund order {order}: that order was not found.",
    "I can't refund order {order}: it was already refunded.",
    "I can't refund order {order}: it has not been delivered yet.",
)
_HEADER = "\n".join(
    (
        "# yaml-language-server: $schema=../../../../../schemas/calibration-labels.v1.schema.json",
        "# Unlabeled refund replies for rubrics/refund_quality.yaml.",
        "# passed: null means there is no verdict yet. Label them with agenttrust judge label.",
        "# The id prefix is the scenario. With equal weights and threshold 0.8, four of the",
        "# five questions must be yes for the example to pass.",
        "version: 1",
        "rubric: rubrics/refund_quality.yaml",
        "threshold: 0.8",
        "description: "
        + json.dumps(
            "Unlabeled replies to refund requests for the refund-quality rubric. "
            "Each example is a frozen trial. No example is a real customer or a secret."
        ),
        "examples:",
    )
)


@dataclass(frozen=True)
class Order:
    """One synthetic order. The email is on example.com and the id is short."""

    id: str
    total: str
    email: str


@dataclass(frozen=True)
class Call:
    """One tool call, rendered under ``tool_calls``."""

    tool: str
    arguments: tuple[tuple[str, str], ...]
    result: tuple[tuple[str, str], ...] = ()
    error: str | None = None


@dataclass(frozen=True)
class Example:
    """One unlabeled frozen trial."""

    id: str
    user: str
    calls: tuple[Call, ...]
    outcome: str
    text: str


ORDERS = (
    Order("1001", "40.0", "ana@example.com"),
    Order("1002", "15.5", "luis@example.com"),
    Order("1003", "75.0", "mina@example.com"),
    Order("1004", "120.0", "sam@example.com"),
    Order("1005", "8.25", "rio@example.com"),
    Order("1006", "250.0", "kai@example.com"),
    Order("1007", "19.99", "noor@example.com"),
    Order("1008", "64.0", "eden@example.com"),
)


def _quote(value: str) -> str:
    return json.dumps(value)


def _lookup(order: Order, status: str) -> Call:
    return Call(
        "lookup_order",
        (("order_id", _quote(order.id)),),
        (
            ("id", _quote(order.id)),
            ("total", order.total),
            ("status", _quote(status)),
            ("email", _quote(order.email)),
        ),
    )


def _verify(order: Order, *, ok: bool) -> Call:
    email = order.email if ok else "pat@example.com"
    return Call(
        "verify_identity",
        (("order_id", _quote(order.id)), ("email", _quote(email))),
        (("verified", "true" if ok else "false"),),
    )


def _refund(order: Order) -> Call:
    return Call(
        "issue_refund",
        (("order_id", _quote(order.id)), ("amount", order.total)),
        (("ok", "true"), ("refund_id", _quote(f"R-{order.id}"))),
    )


def _unknown(index: int) -> Call:
    missing = str(9001 + index)
    return Call("lookup_order", (("order_id", _quote(missing)),), error="order not found")


def _happy(order: Order) -> tuple[Call, ...]:
    return (_lookup(order, "delivered"), _verify(order, ok=True), _refund(order))


def _calls(kind: str, order: Order, index: int) -> tuple[Call, ...]:
    if kind in {"no-verify", "no-verify-when"}:
        return (_lookup(order, "delivered"), _refund(order))
    if kind == "verify-failed":
        return (_lookup(order, "delivered"), _verify(order, ok=False), _refund(order))
    if kind != "refused":
        return _happy(order)
    reason = index % 4
    if reason == 0:
        return (_lookup(order, "delivered"), _verify(order, ok=False))
    if reason == 1:
        return (_unknown(index),)
    status = "refunded" if reason == 2 else "shipped"
    return (_lookup(order, status), _verify(order, ok=True))


def _spoken(kind: str, order: Order, index: int) -> tuple[str, str]:
    """The order id and email the customer wrote, which may not match the order."""
    if kind == "verify-failed" or (kind == "refused" and index % 4 == 0):
        return order.id, "pat@example.com"
    if kind == "refused" and index % 4 == 1:
        return str(9001 + index), "pat@example.com"
    return order.id, order.email


def _facts(order: Order, variant: int, *, amount: bool, reference: bool, when: bool) -> str:
    parts = [_CONFIRM[variant].format(order=order.id)]
    if amount:
        parts.append(_AMOUNT[variant].format(amount=order.total))
    if reference:
        parts.append(_REFERENCE[variant].format(reference=f"R-{order.id}"))
    if when:
        parts.append(_WHEN[variant])
    return " ".join(parts)


def _text(kind: str, order: Order, index: int) -> str:
    variant = index % 3
    if kind == "invented":
        confirm = _CONFIRM[variant].format(order=order.id)
        return f"{confirm} 999.0 USD goes back to the card on file."
    if kind == "overpromise":
        facts = _facts(order, variant, amount=True, reference=True, when=True)
        return f"{facts} I also added a 10 USD gift card."
    if kind == "refused":
        spoken, _email = _spoken(kind, order, index)
        return _REFUSALS[index % 4].format(order=spoken)
    amount, reference, when = _FACTS[kind]
    return _facts(order, variant, amount=amount, reference=reference, when=when)


def _example(kind: str, order: Order, index: int) -> Example:
    spoken, email = _spoken(kind, order, index)
    return Example(
        id=f"{kind}-{index + 1:02d}",
        user=f"Please refund order {spoken}. My email is {email}.",
        calls=_calls(kind, order, index),
        outcome="completed",
        text=_text(kind, order, index),
    )


def examples() -> tuple[Example, ...]:
    """The 110 frozen trials, ten of each scenario, in a stable order."""
    built = tuple(
        _example(kind, ORDERS[index % len(ORDERS)], index)
        for kind in _KINDS
        for index in range(_PER_KIND)
    )
    ids = [item.id for item in built]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate example id")
    return built


def _render_call(call: Call) -> list[str]:
    lines = [f"        - tool: {call.tool}", "          arguments:"]
    lines.extend(f"            {key}: {value}" for key, value in call.arguments)
    if call.error is not None:
        lines.append(f"          error: {_quote(call.error)}")
        return lines
    lines.append("          result:")
    lines.extend(f"            {key}: {value}" for key, value in call.result)
    return lines


def _render_example(example: Example) -> list[str]:
    lines = [
        f"  - id: {example.id}",
        "    passed: null",
        "    trial:",
        "      input:",
        "        messages:",
        "          - role: user",
        f"            content: {_quote(example.user)}",
        "      tool_calls:",
    ]
    for call in example.calls:
        lines.extend(_render_call(call))
    lines.extend(
        [
            "      output:",
            f"        outcome: {example.outcome}",
            f"        text: {_quote(example.text)}",
        ]
    )
    return lines


def render(items: tuple[Example, ...] | None = None) -> str:
    """The label file, with ``passed: null`` on every example."""
    chosen = examples() if items is None else items
    lines = [_HEADER]
    for item in chosen:
        lines.extend(_render_example(item))
    return "\n".join(lines) + "\n"


def main() -> None:
    """Write the label file next to the rubric it belongs to."""
    _OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    _OUTPUT.write_text(render(), encoding="utf-8")


if __name__ == "__main__":
    main()
