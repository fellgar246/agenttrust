"""Redacting a trial's trace stays under a second for ten thousand spans."""

from __future__ import annotations

import json
import sys
import time

import pytest

from agenttrust_core.models.config import RedactionConfig, RedactionPattern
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


def _traced() -> bool:
    """Coverage or a debugger is active, so timings are meaningless."""
    monitoring = sys.monitoring
    return sys.gettrace() is not None or monitoring.get_tool(monitoring.COVERAGE_ID) is not None


@pytest.mark.perf
@pytest.mark.skipif(_traced(), reason="timing is meaningless under coverage or a debugger")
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


@pytest.mark.perf
@pytest.mark.skipif(_traced(), reason="timing is meaningless under coverage or a debugger")
def test_ten_thousand_spans_with_three_patterns_redact_in_under_a_second() -> None:
    padding = "x"
    line = _span(padding)
    while len(line.encode()) < 1024:
        padding += "x" * 64
        line = _span(padding)
    trace = line * 10_000
    redactor = LayeredRedactor(Redactor())
    redactor.use(
        RedactionConfig(
            patterns=(
                RedactionPattern(name="internal-token", regex=r"itk_[A-Za-z0-9]{8}"),
                RedactionPattern(name="session-token", regex=r"sek_[A-Za-z0-9]{8}"),
                RedactionPattern(name="refresh-token", regex=r"tok_[A-Za-z0-9]{8}"),
            )
        )
    )
    start = time.perf_counter()
    redact_trace(trace, redactor)
    assert time.perf_counter() - start < 1.0
