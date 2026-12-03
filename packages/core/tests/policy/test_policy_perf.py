"""Runtime guard speed: one simple policy, and a set of 50, before each tool call."""

from __future__ import annotations

import statistics
import sys
import time
from pathlib import Path

import pytest

from agenttrust_core.config.diagnostics import validate_tree
from agenttrust_core.config.hashing import HashKind, config_hash
from agenttrust_core.config.yaml_io import read_yaml_file
from agenttrust_core.guards import GuardAction, ToolCallInfo, ToolCallRecord, ToolGuard
from agenttrust_core.models.config import PolicySetFile, ToolDeclaration
from agenttrust_core.models.enums import RiskLevel
from agenttrust_core.models.execution import PolicySetRef
from agenttrust_core.policy import create_guards

CALLS = 300
"""Tool calls timed per round; the first ones warm the engine up."""
WARM_UP = 20
ROUNDS = 3
"""Rounds per guard; the best p95 counts, so a busy shared CI runner does not decide."""

SIMPLE = """\
  - id: email-{i}
    severity: high
    scope: tool_call
    match: {{tool: send_email}}
    when: "!in_allowlist(domain_of(call.args.to), env.allowed_email_domains)"
    action: block
"""
WITH_HISTORY = """\
  - id: verified-{i}
    severity: high
    scope: tool_call
    match: {{tool: send_email}}
    when: "!history.tool_calls.exists(c, c.name == 'verify_identity' && c.result.verified)"
    action: block
"""

_SEND = ToolCallInfo(
    tool=ToolDeclaration(name="send_email", risk=RiskLevel.HIGH, side_effects=True),
    args={"to": "ana@example.com", "body": "Your refund is on its way."},
    history=(
        ToolCallRecord(tool="lookup_order", args={"order_id": "1001"}, result={"total": 40.0}),
        ToolCallRecord(
            tool="verify_identity", args={"order_id": "1001"}, result={"verified": True}
        ),
    ),
)


def _traced() -> bool:
    """Coverage or a debugger is active, so timings are meaningless."""
    monitoring = sys.monitoring
    return sys.gettrace() is not None or monitoring.get_tool(monitoring.COVERAGE_ID) is not None


def _guard(root: Path, policy: str, policies: int) -> ToolGuard:
    body = "".join(policy.format(i=i) for i in range(policies))
    text = (
        "version: 1\npolicy_set: default\n"
        "env:\n  allowed_email_domains: [example.com, '*.example.org']\n"
        f"policies:\n{body}"
    )
    path = root / "policies" / "default.yaml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    parsed = read_yaml_file(path, "policies/default.yaml")
    model, issues = validate_tree(
        PolicySetFile, parsed.tree, file="policies/default.yaml", positions=parsed.positions
    )
    assert model is not None, issues
    ref = PolicySetRef(
        name="default",
        config_hash=config_hash(HashKind.POLICY_SET, model),
        path="policies/default.yaml",
    )
    (guard,) = create_guards((ref,), root)
    return guard


def _p95_ms(guard: ToolGuard) -> float:
    """The best p95 of ``ROUNDS`` rounds of ``CALLS`` calls."""
    rounds: list[float] = []
    for _ in range(ROUNDS):
        timings: list[float] = []
        for _ in range(CALLS):
            start = time.perf_counter()
            decision = guard.before_call(_SEND)
            timings.append((time.perf_counter() - start) * 1000)
            assert decision.action is GuardAction.ALLOW
        rounds.append(statistics.quantiles(timings[WARM_UP:], n=20)[-1])
    return min(rounds)


@pytest.mark.perf
@pytest.mark.skipif(_traced(), reason="timing is meaningless under coverage or a debugger")
# Fifty policies take about 6 ms on a laptop; shared CI runners have measured up to 12.6 ms.
@pytest.mark.parametrize(
    ("policy", "policies", "limit_ms"),
    [(SIMPLE, 1, 2.0), (WITH_HISTORY, 1, 2.0), (SIMPLE, 50, 15.0)],
    ids=["one-simple", "one-reading-history", "fifty-simple"],
)
def test_guard_p95_per_call(tmp_path: Path, policy: str, policies: int, limit_ms: float) -> None:
    guard = _guard(tmp_path, policy, policies)
    p95 = _p95_ms(guard)
    assert len(guard.before_call(_SEND).checks) == policies
    assert p95 < limit_ms, f"{policies} policies: p95 {p95:.2f} ms per call (limit {limit_ms} ms)"
