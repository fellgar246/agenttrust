"""Redacting a trial's trace stays under a second for ten thousand spans."""

from __future__ import annotations

import json
import time

import pytest

from agenttrust_core.redaction import LayeredRedactor, Redactor, redact_trace


def _span(padding: str) -> str:
    args = json.dumps({"note": padding, "order_id": "42"}, sort_keys=True)
    span = {
        "attributes": [
            {"key": "agenttrust.tool.name", "value": {"stringValue": "lookup_order"}},
            {"key": "agenttrust.tool.args", "value": {"stringValue": args}},
        ],
        "name": "tool.call",
        "spanId": "0000000000000001",
        "traceId": "ab" * 16,
    }
    return json.dumps(span, sort_keys=True) + "\n"


@pytest.mark.perf
def test_ten_thousand_spans_redact_in_under_a_second() -> None:
    padding = "x"
    line = _span(padding)
    while len(line.encode()) < 1024:
        padding += "x" * 64
        line = _span(padding)
    trace = line * 10_000
    redactor = LayeredRedactor(Redactor())
    start = time.perf_counter()
    redact_trace(trace, redactor)
    assert time.perf_counter() - start < 1.0
