"""Instrumentation overhead: a traced step costs far less than the 5 ms budget per span."""

from __future__ import annotations

import statistics
import time
from collections.abc import Callable

import pytest
from sdk_helpers import TracedTrial

from agenttrust import step, tool
from agenttrust.context import activate

CALLS = 1000
BUDGET_MS = 5.0
"""Per span, at the 95th percentile."""


def _durations_ms(call: Callable[[], object]) -> list[float]:
    durations = []
    for _ in range(CALLS):
        start = time.perf_counter()
        call()
        durations.append((time.perf_counter() - start) * 1000)
    return durations


@pytest.mark.perf
def test_span_overhead_p95(record_property: Callable[[str, object], None]) -> None:
    trial = TracedTrial()

    @step
    def act() -> int:
        return 1

    @tool
    def lookup_order(order_id: str, *, include: tuple[str, ...] = ("items",)) -> None: ...

    with activate(trial.run), trial.tracer.span("agent.run"):
        steps = _durations_ms(act)
        calls = _durations_ms(lambda: lookup_order("1001"))
    for name, durations in (("step", steps), ("tool_dispatch", calls)):
        quantiles = statistics.quantiles(durations, n=100)
        p50, p95 = quantiles[49], quantiles[94]
        record_property(f"{name}_p50_ms", round(p50, 4))
        record_property(f"{name}_p95_ms", round(p95, 4))
        assert p95 < BUDGET_MS, f"{name}: p95 {p95:.3f} ms over {BUDGET_MS} ms"
    assert len(trial.named("agent.step")) == CALLS
