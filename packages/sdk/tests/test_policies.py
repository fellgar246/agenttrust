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
    assert project.hashes is not None
    blocked = _attributes(check)
    assert blocked["agenttrust.policy.id"] == "no-external-email"
    assert blocked["agenttrust.policy.set"] == "default"
    assert blocked["agenttrust.policy.version"] == project.hashes.policy_sets["default"]
    assert blocked["agenttrust.policy.result"] == "violation"
    assert blocked["agenttrust.policy.action"] == "block"
    assert "agenttrust.policy.error" not in blocked
    decision = routed.named("guard.decision")
    assert decision[0]["parentSpanId"] == call["spanId"]

    with activate(routed.run):
        assert tools.call("send_email", {"to": "ana@example.com"}) == {"sent": True}
    passed = routed.named("policy.check")[-1]
    assert _attributes(passed)["agenttrust.policy.result"] == "pass"
    assert "agenttrust.policy.error" not in _attributes(passed)


_ACTIONS = """\
version: 1
policy_set: default
policies:
  - id: needs-approval
    severity: high
    scope: tool_call
    match: {tool: issue_refund}
    when: "true"
    action: require_approval
    message: refunds over 500
  - id: hidden
    severity: low
    scope: tool_result
    match: {tool: send_email}
    when: "true"
    action: redact
"""


def test_require_approval_stops_and_redact_rewrites_the_result(tmp_path: Path) -> None:
    (tmp_path / "policies").mkdir()
    (tmp_path / "policies" / "default.yaml").write_text(_ACTIONS, encoding="utf-8")
    (tmp_path / "suites").mkdir()
    (tmp_path / "suites" / "smoke.yaml").write_text(
        "version: 1\nsuite: smoke\ncases:\n  - id: one\n"
        "    input: {messages: [{role: user, content: hi}]}\n",
        encoding="utf-8",
    )
    (tmp_path / "agenttrust.yaml").write_text(
        "version: 1\nproject: demo\nagent:\n  name: support\n  entrypoint: app.main:run\n"
        "  model: {provider: anthropic, name: small-model}\n"
        "  tools:\n    - {name: issue_refund, risk: high}\n    - {name: send_email, risk: high}\n"
        "policies:\n  - policies/default.yaml\nsuites:\n  - suites/smoke.yaml\n",
        encoding="utf-8",
    )
    project = load_project_or_raise(tmp_path, LoadOptions(environ={}, dotenv=False))
    assert project.hashes is not None
    trial = plan_run(project, seed=1).trials[0]
    guards = create_guards(invocation_for(project, trial).policies, project.root)
    routed = RoutedTrial(tool_request(mocks=MOCKS), guards=guards)
    tools = routed.run.context.tools
    with activate(routed.run), pytest.raises(ToolBlockedError) as caught:
        tools.call("issue_refund", {"amount": 600})
    assert caught.value.policy_id == "needs-approval"
    assert "approval required: refunds over 500" in caught.value.message
    assert tools.history[0].blocked

    with activate(routed.run):
        assert tools.call("send_email", {"to": "ana@example.com"}) == {"sent": True}
    email = routed.named("tool.call")[-1]
    redact = routed.named("policy.check")[-1]
    assert redact["parentSpanId"] == email["spanId"]
    assert _attributes(redact)["agenttrust.policy.action"] == "redact"
    assert _attributes(redact)["agenttrust.policy.result"] == "violation"
    assert _attributes(email).get("agenttrust.guard.blocked") is not True
    assert _attributes(email)["agenttrust.guard.redacted"] is True
    (decision,) = [
        item for item in routed.named("guard.decision") if item["parentSpanId"] == email["spanId"]
    ]
    assert _attributes(decision)["agenttrust.guard.action"] == "redact"
    assert _attributes(decision)["agenttrust.guard.phase"] == "after"
