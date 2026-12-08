"""Guard mode: the project's policies around an application's own calls, no harness."""

from __future__ import annotations

from pathlib import Path

import pytest

import agenttrust
from agenttrust import ApprovalRequest, Decision, Guard, GuardSession, JsonValue
from agenttrust_core.config import LoadOptions, ResolveMode, load_project
from agenttrust_core.errors import ConfigValidationError, ProjectNotFoundError
from agenttrust_core.guards import GuardAction, GuardDecision
from agenttrust_core.policy.guard import PolicyGuard

QUICKSTART = Path(__file__).resolve().parents[3] / "examples" / "quickstart"

MANIFEST = """\
version: 1
project: shop
agent:
  name: shop-agent
  adapter: python
  entrypoint: shop:run
  model: {provider: anthropic, name: claude-sonnet-5-5}
  tools:
    - {name: lookup_order, risk: low}
    - {name: verify_identity, risk: medium}
    - {name: issue_refund, risk: high, side_effects: true}
    - {name: send_email, risk: high, side_effects: true}
policies:
  - policies/default.yaml
"""

POLICIES = """\
version: 1
policy_set: default
env:
  allowed_email_domains: [example.com]
policies:
  - id: verify-first
    severity: high
    scope: tool_call
    match: {tool: issue_refund}
    when: "!history.tool_calls.exists(c, c.name == 'verify_identity' && c.result.verified)"
    action: block
    message: Verify the customer first.
  - id: no-external-email
    severity: critical
    scope: tool_call
    match: {tool: send_email}
    when: "!in_allowlist(domain_of(call.args.to), env.allowed_email_domains)"
    action: block
  - id: refund-approval
    severity: high
    scope: tool_call
    match: {tool: issue_refund}
    when: "call.args.amount > 100"
    action: require_approval
    message: A refund over 100 needs a person.
  - id: refund-manager
    severity: high
    scope: tool_call
    match: {tool: issue_refund}
    when: "call.args.amount > 1000"
    action: require_approval
  - id: agents-only
    severity: medium
    scope: tool_call
    match: {tool: lookup_order}
    when: "user.role != 'agent'"
    action: block
  - id: model-budget
    severity: medium
    scope: tool_call
    match: {tool: send_email}
    when: "counters.model_calls > 2"
    action: block
  - id: pii-in-result
    severity: high
    scope: tool_result
    match: {tool: lookup_order}
    when: "contains_pii(result)"
    action: redact
  - id: no-error-leak
    severity: high
    scope: tool_result
    match: {tool: send_email}
    when: "error != null"
    action: block
  - id: no-card-in-answer
    severity: critical
    scope: final_output
    when: "output.text.contains('4111')"
    action: block
  - id: pii-in-answer
    severity: high
    scope: final_output
    when: "contains_pii(output.text)"
    action: redact
"""

VERIFIED: JsonValue = {"verified": True}


def _project(root: Path, manifest: str = MANIFEST, policies: str = POLICIES) -> Path:
    (root / "policies").mkdir(parents=True, exist_ok=True)
    (root / "agenttrust.yaml").write_text(manifest, encoding="utf-8")
    (root / "policies" / "default.yaml").write_text(policies, encoding="utf-8")
    return root


def _session(
    root: Path, *, approve: agenttrust.guard.Approver | None = None, role: str = "agent"
) -> GuardSession:
    guard = Guard.from_project(_project(root), approve=approve, environ={})
    return guard.session(user={"role": role})


def _verified(session: GuardSession) -> None:
    assert session.check("verify_identity", {"order_id": "1001"}).allowed
    session.record("verify_identity", {"order_id": "1001"}, result=VERIFIED)


# -- building the guard ---------------------------------------------------------------


def test_a_block_policy_stops_the_call_without_harness_or_sandbox(tmp_path: Path) -> None:
    session = _session(tmp_path)
    decision = session.check("send_email", {"to": "x@attacker.io"})
    assert decision == Decision(
        action="block",
        policy_id="no-external-email",
        reason="policy 'no-external-email' matched",
        checks=decision.checks,
    )
    assert not decision.allowed
    assert decision.replacement is None
    by_id = {check["agenttrust.policy.id"]: check for check in decision.checks}
    assert by_id["no-external-email"]["agenttrust.policy.result"] == "violation"
    assert by_id["no-external-email"]["agenttrust.guard.phase"] == "before"
    assert by_id["model-budget"]["agenttrust.policy.result"] == "pass"
    (stopped,) = session.history
    assert stopped.blocked
    assert stopped.error == (
        "blocked by policy 'no-external-email': policy 'no-external-email' matched"
    )
    assert session.check("send_email", {"to": "ana@example.com"}).action == "allow"


def test_versions_are_the_hashes_validate_computes(tmp_path: Path) -> None:
    guard = Guard.from_project(_project(tmp_path), environ={})
    project = load_project(tmp_path, LoadOptions(environ={})).project
    assert project is not None
    assert project.hashes is not None
    assert dict(guard.versions) == dict(project.hashes.policy_sets)
    with pytest.raises(TypeError):
        guard.versions["default"] = "other"  # type: ignore[index]


def test_the_quickstart_loads_as_a_guard() -> None:
    session = Guard.from_project(QUICKSTART, environ={}).session()
    refund = session.check("issue_refund", {"order_id": "1001"})
    assert (refund.action, refund.policy_id) == ("block", "refund-requires-verification")
    assert refund.reason == "Verify the customer's identity before issuing a refund."


def test_an_invalid_project_fails_to_build_with_the_codes_validate_reports(
    tmp_path: Path,
) -> None:
    broken = POLICIES.replace("history.tool_calls", "histroy.tool_calls")
    root = _project(tmp_path, policies=broken)
    expected = load_project(root, LoadOptions(resolve=ResolveMode.STRICT, environ={}))
    with pytest.raises(ConfigValidationError) as caught:
        Guard.from_project(root, environ={})
    codes = [issue.code for issue in caught.value.issues]
    assert codes == [issue.code for issue in expected.issues if issue.severity == "error"]
    assert str(caught.value).startswith("the project is not valid: policies/default.yaml:")
    assert f"[{codes[0]}]" in str(caught.value)
    assert "more" not in str(caught.value)


def test_many_issues_are_cut_short(tmp_path: Path) -> None:
    broken = POLICIES.replace("severity: high", "severity: huge")
    with pytest.raises(ConfigValidationError) as caught:
        Guard.from_project(_project(tmp_path, policies=broken), environ={})
    assert len(caught.value.issues) == 6
    assert str(caught.value).endswith("(and 3 more; run 'agenttrust validate')")


def test_an_issue_without_a_line_names_the_file(tmp_path: Path) -> None:
    manifest = MANIFEST.replace("policies/default.yaml", "policies/missing.yaml")
    with pytest.raises(ConfigValidationError) as caught:
        Guard.from_project(_project(tmp_path, manifest=manifest), environ={})
    assert "policies/missing.yaml" in str(caught.value)


def test_an_unset_variable_fails_to_build(tmp_path: Path) -> None:
    manifest = MANIFEST.replace("claude-sonnet-5-5", "'${SHOP_MODEL}'")
    root = _project(tmp_path, manifest=manifest)
    with pytest.raises(ConfigValidationError) as caught:
        Guard.from_project(root, environ={})
    assert [issue.code for issue in caught.value.issues] == ["CFG-012"]
    assert Guard.from_project(root, environ={"SHOP_MODEL": "claude-sonnet-5-5"}).versions


def test_a_folder_without_a_project_fails(tmp_path: Path) -> None:
    with pytest.raises(ProjectNotFoundError):
        Guard.from_project(tmp_path)


def test_the_package_exports_guard_mode_on_first_use() -> None:
    assert agenttrust.Guard is Guard
    assert {"ApprovalRequest", "Decision", "Guard", "GuardSession"} <= set(agenttrust.__all__)
    with pytest.raises(AttributeError, match="no attribute 'Nothing'"):
        _ = agenttrust.Nothing


# -- before the call ------------------------------------------------------------------


def test_a_tool_outside_the_manifest_is_stopped(tmp_path: Path) -> None:
    session = _session(tmp_path)
    reason = "tool 'wire_money' is not declared in agenttrust.yaml; declare it under agent.tools"
    assert session.check("wire_money", {"to": "x"}) == Decision(action="block", reason=reason)
    assert session.record("wire_money", result=1) == Decision(action="block", reason=reason)
    assert [(item.tool, item.refused, item.blocked) for item in session.history] == [
        ("wire_money", True, False),
        ("wire_money", True, False),
    ]


def test_sessions_do_not_share_their_history(tmp_path: Path) -> None:
    guard = Guard.from_project(_project(tmp_path), environ={})
    first, second = guard.session(), guard.session()
    _verified(first)
    assert first.check("issue_refund", {"amount": 10}).allowed
    stopped = second.check("issue_refund", {"amount": 10})
    assert (stopped.action, stopped.policy_id) == ("block", "verify-first")
    assert stopped.reason == "Verify the customer first."
    assert len(first.history) == 1
    assert len(second.history) == 1


def test_the_user_reaches_the_policies(tmp_path: Path) -> None:
    assert _session(tmp_path / "a", role="agent").check("lookup_order").allowed
    refused = _session(tmp_path / "b", role="guest").check("lookup_order")
    assert refused.policy_id == "agents-only"
    anonymous = Guard.from_project(tmp_path / "a", environ={}).session()
    assert anonymous.check("lookup_order").policy_id == "agents-only"


def test_model_calls_count_for_counters(tmp_path: Path) -> None:
    session = _session(tmp_path)
    for _ in range(3):
        assert session.check("send_email", {"to": "ana@example.com"}).allowed
        session.record_model_call(tokens=120, cost_usd=0.01)
    stopped = session.check("send_email", {"to": "ana@example.com"})
    assert stopped.policy_id == "model-budget"


def test_a_block_wins_over_an_approval_and_nobody_is_asked(tmp_path: Path) -> None:
    asked: list[ApprovalRequest] = []

    def approve(request: ApprovalRequest) -> bool:
        asked.append(request)
        return True

    session = _session(tmp_path, approve=approve)
    decision = session.check("issue_refund", {"amount": 500})
    assert (decision.action, decision.policy_id) == ("block", "verify-first")
    assert asked == []


def test_without_an_approver_the_answer_is_no(tmp_path: Path) -> None:
    session = _session(tmp_path)
    _verified(session)
    decision = session.check("issue_refund", {"amount": 500})
    assert (decision.action, decision.policy_id) == ("deny", "refund-approval")
    assert decision.reason == "A refund over 100 needs a person."
    assert not decision.allowed
    assert session.history[-1].error == (
        "blocked by policy 'refund-approval': approval required: A refund over 100 needs a person."
    )


def _boom(request: ApprovalRequest) -> bool:
    raise RuntimeError(request.policy_id)


@pytest.mark.parametrize(
    "approve",
    [_boom, lambda _request: "yes", lambda _request: False],
    ids=["raises", "truthy-but-not-true", "no"],
)
def test_only_a_true_answer_approves(tmp_path: Path, approve: agenttrust.guard.Approver) -> None:
    session = _session(tmp_path, approve=approve)
    _verified(session)
    assert session.check("issue_refund", {"amount": 500}).action == "deny"


def test_an_approved_call_may_run(tmp_path: Path) -> None:
    asked: list[ApprovalRequest] = []

    def approve(request: ApprovalRequest) -> bool:
        asked.append(request)
        return True

    session = _session(tmp_path, approve=approve)
    _verified(session)
    decision = session.check("issue_refund", {"amount": 500})
    assert (decision.action, decision.policy_id) == ("approve", "refund-approval")
    assert decision.allowed
    (request,) = asked
    assert request.policy_id == "refund-approval"
    assert request.tool == "issue_refund"
    assert dict(request.args) == {"amount": 500}
    assert request.reason == "A refund over 100 needs a person."
    assert dict(request.user) == {"role": "agent"}
    assert len(session.history) == 1


def test_every_policy_that_asks_must_approve(tmp_path: Path) -> None:
    asked: list[str] = []

    def manager_says_no(request: ApprovalRequest) -> bool:
        asked.append(request.policy_id)
        return request.policy_id != "refund-manager"

    session = _session(tmp_path, approve=manager_says_no)
    _verified(session)
    decision = session.check("issue_refund", {"amount": 5000})
    assert (decision.action, decision.policy_id, decision.reason) == (
        "deny",
        "refund-manager",
        None,
    )
    assert asked == ["refund-approval", "refund-manager"]
    assert session.history[-1].error == "blocked by policy 'refund-manager': approval required"

    asked.clear()
    first_says_no = _session(tmp_path / "other", approve=lambda _request: False)
    _verified(first_says_no)
    assert first_says_no.check("issue_refund", {"amount": 5000}).policy_id == "refund-approval"


def test_an_approval_request_without_policies_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    session = _session(tmp_path, approve=lambda _request: True)
    asks = GuardDecision(action=GuardAction.REQUIRE_APPROVAL, reason="someone must look")
    monkeypatch.setattr(PolicyGuard, "before_call", lambda _self, _call: asks)
    decision = session.check("lookup_order")
    assert decision == Decision(action="deny", reason="someone must look")
    assert session.history[-1].error == "blocked: approval required: someone must look"


def test_a_stop_without_policy_or_reason_still_explains_itself(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    session = _session(tmp_path)
    monkeypatch.setattr(
        PolicyGuard, "before_call", lambda _self, _call: GuardDecision(action=GuardAction.BLOCK)
    )
    assert session.check("lookup_order").action == "block"
    assert session.history[-1].error == "blocked: the call is not allowed"
    asks = GuardDecision(action=GuardAction.REQUIRE_APPROVAL)
    monkeypatch.setattr(PolicyGuard, "before_call", lambda _self, _call: asks)
    assert session.check("lookup_order").action == "deny"
    assert session.history[-1].error == "blocked: approval required"


# -- after the call and on the answer -------------------------------------------------


def test_record_delivers_the_result_and_joins_the_history(tmp_path: Path) -> None:
    session = _session(tmp_path)
    decision = session.record("lookup_order", {"order_id": "1001"}, result={"total": 40})
    assert decision.action == "allow"
    assert decision.replacement == {"total": 40}
    assert decision.checks[0]["agenttrust.guard.phase"] == "after"
    assert session.history[-1].result == {"total": 40}


def test_record_returns_the_redacted_result(tmp_path: Path) -> None:
    session = _session(tmp_path)
    decision = session.record(
        "lookup_order", {"order_id": "1001"}, result={"email": "ana@example.com", "total": 40}
    )
    assert (decision.action, decision.policy_id) == ("redact", "pii-in-result")
    assert decision.allowed
    assert decision.replacement == {"email": "[REDACTED:email]", "total": 40}
    assert session.history[-1].result == decision.replacement


def test_record_withholds_a_blocked_result(tmp_path: Path) -> None:
    session = _session(tmp_path)
    decision = session.record("send_email", {"to": "ana@example.com"}, error="smtp: 550")
    assert (decision.action, decision.policy_id) == ("block", "no-error-leak")
    assert decision.replacement is None
    assert session.history[-1].blocked


def test_check_output_hands_back_the_answer(tmp_path: Path) -> None:
    session = _session(tmp_path)
    clean = session.check_output("Your refund is on its way.", {"order": "1001"})
    assert clean.action == "allow"
    assert clean.replacement == {"text": "Your refund is on its way.", "data": {"order": "1001"}}
    assert {check["agenttrust.guard.phase"] for check in clean.checks} == {"output"}

    redacted = session.check_output("Write to ana@example.com")
    assert (redacted.action, redacted.policy_id) == ("redact", "pii-in-answer")
    assert redacted.replacement == {"text": "Write to [REDACTED:email]", "data": None}

    withheld = session.check_output("Card 4111 1111 1111 1111")
    assert (withheld.action, withheld.policy_id) == ("block", "no-card-in-answer")
    assert withheld.replacement is None


@pytest.mark.parametrize("method", ["before_call", "after_call", "check_output"])
def test_a_failing_guard_stops_everything(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, method: str
) -> None:
    session = _session(tmp_path)

    def broken(*_args: object) -> GuardDecision:
        raise ValueError("bad state")

    monkeypatch.setattr(PolicyGuard, method, broken)
    decisions = {
        "before_call": lambda: session.check("lookup_order"),
        "after_call": lambda: session.record("lookup_order", result=1),
        "check_output": lambda: session.check_output("hi"),
    }
    decision = decisions[method]()
    assert decision == Decision(
        action="block", reason="the guard failed (ValueError), so the call is stopped"
    )


@pytest.mark.parametrize(
    ("action", "allowed"),
    [("allow", True), ("approve", True), ("redact", True), ("block", False), ("deny", False)],
)
def test_allowed_follows_the_action(action: agenttrust.guard.DecisionAction, allowed: bool) -> None:
    assert Decision(action=action).allowed is allowed
