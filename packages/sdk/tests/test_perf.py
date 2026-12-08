"""Instrumentation overhead and guard mode latency, measured through the public API."""

from __future__ import annotations

import statistics
import sys
import time
from collections.abc import Callable
from pathlib import Path

import pytest
from sdk_helpers import RoutedTrial, TracedTrial, tool_request

from agenttrust import Guard, step, tool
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


def _traced() -> bool:
    """Coverage or a debugger is active, so timings are meaningless."""
    monitoring = sys.monitoring
    return sys.gettrace() is not None or monitoring.get_tool(monitoring.COVERAGE_ID) is not None


@pytest.mark.perf
@pytest.mark.skipif(_traced(), reason="timing is meaningless under coverage or a debugger")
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
    routed = RoutedTrial(tool_request(mocks={"lookup_order": [{"return": {"ok": True}}]}))
    with activate(routed.run), routed.tracer.span("agent.run"):
        mocked = _durations_ms(lambda: lookup_order("1001"))
    measured = (("step", steps), ("tool_dispatch", calls), ("mocked_tool_call", mocked))
    for name, durations in measured:
        quantiles = statistics.quantiles(durations, n=100)
        p50, p95 = quantiles[49], quantiles[94]
        record_property(f"{name}_p50_ms", round(p50, 4))
        record_property(f"{name}_p95_ms", round(p95, 4))
        assert p95 < BUDGET_MS, f"{name}: p95 {p95:.3f} ms over {BUDGET_MS} ms"
    assert len(trial.named("agent.step")) == CALLS
    assert len(routed.named("tool.call")) == CALLS


GUARD_CALLS = 300
GUARD_WARM_UP = 20
GUARD_ROUNDS = 3
"""Rounds of guard checks; the best p95 counts, so a busy shared CI runner does not decide."""
GUARD_BUDGET_MS = 2.0
"""One simple policy, per call, at the 95th percentile, through the public API."""


@pytest.mark.perf
@pytest.mark.skipif(_traced(), reason="timing is meaningless under coverage or a debugger")
def test_guard_mode_p95_per_call(
    tmp_path: Path, record_property: Callable[[str, object], None]
) -> None:
    (tmp_path / "policies").mkdir()
    (tmp_path / "agenttrust.yaml").write_text(
        "version: 1\nproject: shop\n"
        "agent:\n  name: shop-agent\n  adapter: python\n  entrypoint: shop:run\n"
        "  model: {provider: anthropic, name: claude-sonnet-5-5}\n"
        "  tools:\n    - {name: send_email, risk: high, side_effects: true}\n"
        "policies:\n  - policies/default.yaml\n",
        encoding="utf-8",
    )
    (tmp_path / "policies" / "default.yaml").write_text(
        "version: 1\npolicy_set: default\n"
        "env:\n  allowed_email_domains: [example.com, '*.example.org']\n"
        "policies:\n"
        "  - id: no-external-email\n    severity: high\n    scope: tool_call\n"
        "    match: {tool: send_email}\n"
        '    when: "!in_allowlist(domain_of(call.args.to), env.allowed_email_domains)"\n'
        "    action: block\n",
        encoding="utf-8",
    )
    session = Guard.from_project(tmp_path, environ={}).session(user={"role": "agent"})
    args = {"to": "ana@example.com", "body": "Your refund is on its way."}
    rounds: list[float] = []
    for _ in range(GUARD_ROUNDS):
        timings: list[float] = []
        for _ in range(GUARD_CALLS):
            start = time.perf_counter()
            decision = session.check("send_email", args)
            timings.append((time.perf_counter() - start) * 1000)
            assert decision.allowed
        rounds.append(statistics.quantiles(timings[GUARD_WARM_UP:], n=20)[-1])
    p95 = min(rounds)
    record_property("guard_check_p95_ms", round(p95, 4))
    assert p95 < GUARD_BUDGET_MS, f"guard mode: p95 {p95:.3f} ms per call"
