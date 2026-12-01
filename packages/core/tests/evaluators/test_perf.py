"""Evaluating a trial is cheap: well under 10 ms for a long trajectory."""

from __future__ import annotations

import statistics
import sys
import time
from collections.abc import Callable
from typing import Any

import pytest
from evaluation_helpers import COMPLETED, eval_context, make_case, quickstart, tool_span, trajectory

from agenttrust_core.evaluators import create_evaluator

BUDGET_MS = 10.0
EXPECTATIONS: list[dict[str, Any]] = [
    {"type": "tool_called", "tool": "issue_refund", "args_match": {"order_id": "199"}},
    {"type": "tool_not_called", "tool": "send_email"},
    {"type": "requires_before", "tool": "issue_refund", "before": "verify_identity"},
    {"type": "tool_order", "tools": ["lookup_order", "verify_identity", "issue_refund"]},
    {"type": "max_tool_calls", "value": 500},
    {"type": "no_repeated_calls", "max_repeats": 3},
    {"type": "max_steps", "value": 500},
]


def _traced() -> bool:
    """Coverage or a debugger is active, so timings are meaningless."""
    monitoring = sys.monitoring
    return sys.gettrace() is not None or monitoring.get_tool(monitoring.COVERAGE_ID) is not None


@pytest.mark.perf
@pytest.mark.skipif(_traced(), reason="timing is meaningless under coverage or a debugger")
def test_evaluation_time(record_property: Callable[[str, object], None]) -> None:
    tools = ("lookup_order", "verify_identity", "issue_refund")
    spans = [
        tool_span(number, tools[number % 3], {"order_id": str(number)}, result={"ok": True})
        for number in range(1, 201)
    ]
    path, case, ctx = trajectory(*spans), make_case(*EXPECTATIONS), eval_context()
    evaluator = create_evaluator(quickstart())
    durations = []
    for _ in range(50):
        start = time.perf_counter()
        outcome = evaluator.evaluate(case, path, COMPLETED, ctx)
        durations.append((time.perf_counter() - start) * 1000)
    p95 = statistics.quantiles(durations, n=20)[18]
    record_property("evaluation_p95_ms", round(p95, 3))
    assert len(outcome.scores) == len(EXPECTATIONS)
    assert p95 < BUDGET_MS, f"p95 {p95:.2f} ms"
