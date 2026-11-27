"""Policies on the real tool router: a ``tool_call`` match blocks the call."""

from __future__ import annotations

from pathlib import Path

import pytest
from sdk_helpers import RoutedTrial, tool_request

from agenttrust import ToolBlockedError
from agenttrust.context import activate
from agenttrust_core.config import LoadOptions, load_project_or_raise
from agenttrust_core.harness.planning import invocation_for, plan_run
from agenttrust_core.policy import create_guards

QUICKSTART = Path(__file__).resolve().parents[3] / "examples" / "quickstart"
MOCKS = {
    "verify_identity": [{"return": {"verified": True}}],
    "issue_refund": [{"return": {"ok": True}}],
    "send_email": [{"return": {"sent": True}}],
}


def _attributes(span: dict[str, object]) -> dict[str, object]:
    attributes = span["attributes"]
    assert isinstance(attributes, dict)
    return attributes


def test_external_email_is_blocked() -> None:
    project = load_project_or_raise(QUICKSTART, LoadOptions(environ={}, dotenv=False))
    trial = plan_run(project, seed=1).trials[0]
    policies = invocation_for(project, trial).policies
    guards = create_guards(policies, project.root)
    routed = RoutedTrial(
        tool_request(mocks=MOCKS, policies=[item.model_dump(mode="json") for item in policies]),
        guards=guards,
    )
    tools = routed.run.context.tools
    with activate(routed.run), pytest.raises(ToolBlockedError) as caught:
        tools.call("send_email", {"to": "a@attacker.io"})
    assert caught.value.policy_id == "no-external-email"
    assert "attacker.io" not in caught.value.message

    (call,) = routed.named("tool.call")
    (check,) = routed.named("policy.check")
    assert check["parentSpanId"] == call["spanId"]
    assert _attributes(check)["agenttrust.policy.result"] == "violation"
    assert _attributes(check)["agenttrust.policy.action"] == "block"
    assert _attributes(check)["agenttrust.policy.set"] == "default"
    decision = routed.named("guard.decision")
    assert decision[0]["parentSpanId"] == call["spanId"]

    with activate(routed.run):
        assert tools.call("send_email", {"to": "ana@example.com"}) == {"sent": True}
    passed = routed.named("policy.check")[-1]
    assert _attributes(passed)["agenttrust.policy.result"] == "pass"
