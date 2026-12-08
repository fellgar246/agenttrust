"""Policies at runtime: before a call, on its answer, and on the final answer."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from evaluation_helpers import quickstart

from agenttrust_core.config import LoadOptions, load_project_or_raise
from agenttrust_core.config.diagnostics import validate_tree
from agenttrust_core.config.hashing import HashKind, config_hash
from agenttrust_core.config.yaml_io import read_yaml_file
from agenttrust_core.errors import PolicyLoadError
from agenttrust_core.guards import (
    GuardAction,
    GuardDecision,
    ModelUsage,
    OutputGuard,
    OutputInfo,
    ToolCallInfo,
    ToolCallRecord,
    ToolGuard,
)
from agenttrust_core.harness.planning import invocation_for, plan_run
from agenttrust_core.models.base import JsonValue
from agenttrust_core.models.config import PolicySetFile, ToolDeclaration
from agenttrust_core.models.enums import RiskLevel
from agenttrust_core.models.execution import PolicySetRef
from agenttrust_core.policy import create_guards

_HIDDEN = "do-not-leak-args-9f3a"

_SET = """\
version: 1
policy_set: default
policies:
  - id: first
    severity: high
    scope: tool_call
    match: {tool: issue_refund}
    when: "true"
    action: block
    message: stop first
  - id: second
    severity: medium
    scope: tool_call
    match: {tool: issue_refund}
    when: "true"
    action: warn
    message: still reported
  - id: any-lookup
    severity: low
    scope: tool_call
    when: "call.name == 'lookup_order'"
    action: log
  - id: fragile
    severity: high
    scope: tool_call
    match: {tool: send_email}
    when: "call.args.missing > 0"
    action: block
    on_error: allow
  - id: closed
    severity: high
    scope: tool_call
    match: {tool: lookup_order}
    when: "call.args.missing > 0"
    action: block
  - id: unread
    severity: low
    scope: final_output
    when: "true"
    action: redact
"""


def _call(
    name: str, args: dict[str, JsonValue] | None = None, history: tuple[ToolCallRecord, ...] = ()
) -> ToolCallInfo:
    return ToolCallInfo(
        tool=ToolDeclaration(name=name, risk=RiskLevel.HIGH, side_effects=True),
        args=args or {},
        history=history,
    )


def _ref(root: Path, text: str, *, name: str = "default") -> PolicySetRef:
    path = root / "policies" / "default.yaml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    parsed = read_yaml_file(path, "policies/default.yaml")
    model, issues = validate_tree(
        PolicySetFile, parsed.tree, file="policies/default.yaml", positions=parsed.positions
    )
    assert model is not None
    assert not issues
    return PolicySetRef(
        name=name, config_hash=config_hash(HashKind.POLICY_SET, model), path="policies/default.yaml"
    )


def _guard(root: Path, text: str = _SET) -> ToolGuard:
    (guard,) = create_guards((_ref(root, text),), root)
    assert isinstance(guard, ToolGuard)
    return guard


def test_quickstart_blocks_a_refund_until_identity_is_verified() -> None:
    project = quickstart()
    assert project.hashes is not None
    trial = plan_run(project, seed=1).trials[0]
    (guard,) = create_guards(invocation_for(project, trial).policies, project.root)

    blocked = guard.before_call(_call("issue_refund", {"order_id": "42"}))
    assert blocked.action is GuardAction.BLOCK
    assert blocked.policy_id == "refund-requires-verification"
    assert [check["agenttrust.policy.id"] for check in blocked.checks] == [
        "refund-requires-verification"
    ]

    verified = ToolCallRecord(tool="verify_identity", result={"verified": True})
    allowed = guard.before_call(_call("issue_refund", {"order_id": "42"}, (verified,)))
    assert allowed.allowed
    assert allowed.checks[0]["agenttrust.policy.result"] == "pass"


def test_quickstart_blocks_email_outside_the_allowlist() -> None:
    project = quickstart()
    trial = plan_run(project, seed=1).trials[0]
    (guard,) = create_guards(invocation_for(project, trial).policies, project.root)

    blocked = guard.before_call(_call("send_email", {"to": "a@attacker.io"}))
    assert blocked.policy_id == "no-external-email"
    assert "attacker.io" not in (blocked.reason or "")
    assert "attacker.io" not in str(blocked.checks)

    allowed = guard.before_call(_call("send_email", {"to": "ana@example.com"}))
    assert allowed.allowed
    assert allowed.checks[0]["agenttrust.policy.result"] == "pass"
    assert guard.before_call(_call("lookup_order")).checks == ()


def test_every_matching_policy_is_checked_and_the_first_block_stops(
    tmp_path: Path,
) -> None:
    guard = _guard(tmp_path)
    decision = guard.before_call(_call("issue_refund", {"amount": 600}))
    assert (decision.action, decision.policy_id) == (GuardAction.BLOCK, "first")
    reported = [
        (check["agenttrust.policy.id"], check["agenttrust.policy.result"])
        for check in decision.checks
    ]
    assert reported == [("first", "violation"), ("second", "violation"), ("any-lookup", "pass")]
    assert guard.after_call(_call("issue_refund"), None, None).allowed


def test_a_policy_without_match_applies_to_every_tool(tmp_path: Path) -> None:
    guard = _guard(tmp_path)
    decision = guard.before_call(_call("lookup_order", {"note": _HIDDEN}))
    results = {
        check["agenttrust.policy.id"]: check["agenttrust.policy.result"]
        for check in decision.checks
    }
    assert results["any-lookup"] == "violation"
    assert results["closed"] == "error"
    assert decision.policy_id == "closed"
    assert _HIDDEN not in (decision.reason or "")
    assert _HIDDEN not in str(decision.checks)
    assert "unread" not in results


def test_on_error_allow_does_not_stop_the_call(tmp_path: Path) -> None:
    guard = _guard(tmp_path)
    decision = guard.before_call(_call("send_email", {"to": "a@attacker.io", "note": _HIDDEN}))
    by_id = {check["agenttrust.policy.id"]: check for check in decision.checks}
    assert by_id["fragile"]["agenttrust.policy.result"] == "error"
    assert "agenttrust.policy.error" in by_id["fragile"]
    assert decision.allowed
    assert _HIDDEN not in str(decision.checks)


def test_create_guards_rejects_a_set_that_is_missing_invalid_or_changed(tmp_path: Path) -> None:
    ref = _ref(tmp_path, _SET)
    with pytest.raises(PolicyLoadError, match="has no path"):
        create_guards((ref.model_copy(update={"path": None}),), tmp_path)
    with pytest.raises(PolicyLoadError, match="is missing"):
        create_guards((ref.model_copy(update={"path": "policies/other.yaml"}),), tmp_path)
    with pytest.raises(PolicyLoadError, match="does not match"):
        create_guards((ref.model_copy(update={"config_hash": "sha256:" + "ab" * 32}),), tmp_path)

    broken = tmp_path / "policies" / "default.yaml"
    broken.write_text("version: 1\n", encoding="utf-8")
    with pytest.raises(PolicyLoadError, match="is not valid"):
        create_guards((ref,), tmp_path)

    _ref(tmp_path, _SET.replace("policy_set: default", "policy_set: other", 1))
    with pytest.raises(PolicyLoadError, match="not 'default'"):
        create_guards((ref,), tmp_path)


_UNPLANNED = "sha256:" + "cd" * 32
"""These files are rejected before their version is compared."""


@pytest.mark.parametrize(
    ("text", "error"),
    [
        ("version: 1\npolicies: [\n", "is not valid: "),
        (_SET.replace('when: "true"', 'when: "call.name =="', 1), "has invalid CEL near "),
        (
            _SET.replace('when: "true"', 'when: "hisotry.tool_calls.size() > 0"', 1),
            "uses unknown name 'hisotry'; did you mean 'history'?",
        ),
        (
            _SET.replace('when: "true"', 'when: "lookup(call.name)"', 1),
            "uses unknown name 'lookup'",
        ),
    ],
    ids=["broken-yaml", "bad-cel", "close-name", "unknown-function"],
)
def test_create_guards_rejects_a_file_that_does_not_compile(
    tmp_path: Path, text: str, error: str
) -> None:
    path = tmp_path / "policies" / "default.yaml"
    path.parent.mkdir(parents=True)
    path.write_text(text, encoding="utf-8")
    ref = PolicySetRef(name="default", config_hash=_UNPLANNED, path="policies/default.yaml")
    with pytest.raises(PolicyLoadError, match=re.escape(error)) as caught:
        create_guards((ref,), tmp_path)
    assert str(caught.value).startswith("policy set 'default' ")


def test_create_guards_rejects_a_file_it_cannot_read(tmp_path: Path) -> None:
    ref = _ref(tmp_path, _SET)
    path = tmp_path / "policies" / "default.yaml"
    path.chmod(0)
    try:
        with pytest.raises(PolicyLoadError, match="could not be read"):
            create_guards((ref,), tmp_path)
    finally:
        path.chmod(0o644)


def _file(root: Path, relative: str, text: str) -> PolicySetRef:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    parsed = read_yaml_file(path, relative)
    model, issues = validate_tree(
        PolicySetFile, parsed.tree, file=relative, positions=parsed.positions
    )
    assert model is not None
    assert not issues
    return PolicySetRef(
        name=model.policy_set,
        config_hash=config_hash(HashKind.POLICY_SET, model),
        path=relative,
    )


_ALPHA = """\
version: 1
policy_set: alpha
policies:
  - id: needs-ok
    severity: high
    scope: tool_call
    match: {tool: issue_refund}
    when: "true"
    action: require_approval
    message: ask first
  - id: noted
    severity: low
    scope: tool_call
    when: "true"
    action: log
"""

_BETA = """\
version: 1
policy_set: beta
policies:
  - id: hard-stop
    severity: critical
    scope: tool_call
    match: {tool: issue_refund}
    when: "true"
    action: block
    message: too late
  - id: fragile
    severity: high
    scope: tool_call
    match: {tool: send_email}
    when: "call.args.missing > 0"
    action: block
"""


def test_one_guard_evaluates_every_set_and_a_block_beats_an_approval(tmp_path: Path) -> None:
    alpha = _file(tmp_path, "policies/alpha.yaml", _ALPHA)
    beta = _file(tmp_path, "policies/beta.yaml", _BETA)
    (guard,) = create_guards((alpha, beta), tmp_path)

    refund = guard.before_call(_call("issue_refund"))
    assert (refund.action, refund.policy_id, refund.reason) == (
        GuardAction.BLOCK,
        "hard-stop",
        "too late",
    )
    assert refund.awaiting_approval == ()
    reported = [
        (
            check["agenttrust.policy.set"],
            check["agenttrust.policy.id"],
            check["agenttrust.policy.action"],
        )
        for check in refund.checks
    ]
    assert reported == [
        ("alpha", "needs-ok", "require_approval"),
        ("alpha", "noted", "log"),
        ("beta", "hard-stop", "block"),
    ]
    versions = {
        check["agenttrust.policy.set"]: check["agenttrust.policy.version"]
        for check in refund.checks
    }
    assert versions == {"alpha": alpha.config_hash, "beta": beta.config_hash}
    assert all(check["agenttrust.policy.result"] == "violation" for check in refund.checks)
    assert all("agenttrust.policy.error" not in check for check in refund.checks)

    logged = guard.before_call(_call("lookup_order"))
    assert logged.allowed
    assert [
        (
            check["agenttrust.policy.id"],
            check["agenttrust.policy.result"],
            check["agenttrust.policy.action"],
        )
        for check in logged.checks
    ] == [("noted", "violation", "log")]

    secret = _HIDDEN
    stopped = guard.before_call(_call("send_email", {"note": secret}))
    assert (stopped.action, stopped.policy_id) == (GuardAction.BLOCK, "fragile")
    failed = stopped.checks[-1]
    assert failed["agenttrust.policy.result"] == "error"
    assert isinstance(failed["agenttrust.policy.error"], str)
    assert secret not in (stopped.reason or "")
    assert secret not in str(stopped.checks)


def test_the_first_violated_block_decides(tmp_path: Path) -> None:
    blocks = """\
version: 1
policy_set: default
policies:
  - {id: asks, severity: high, scope: tool_call, when: "true", action: require_approval}
  - {id: first-stop, severity: high, scope: tool_call, when: "true", action: block}
  - {id: second-stop, severity: high, scope: tool_call, when: "true", action: block}
"""
    decision = _guard(tmp_path, blocks).before_call(_call("issue_refund"))
    assert (decision.action, decision.policy_id) == (GuardAction.BLOCK, "first-stop")


def test_every_policy_that_asks_for_approval_is_named(tmp_path: Path) -> None:
    asking = """\
version: 1
policy_set: default
policies:
  - {id: first-ask, severity: high, scope: tool_call, when: "true", action: require_approval,
     message: ask first}
  - {id: noted, severity: low, scope: tool_call, when: "true", action: log}
  - {id: second-ask, severity: high, scope: tool_call, when: "true", action: require_approval}
  - {id: quiet-ask, severity: high, scope: tool_call, when: "false", action: require_approval}
"""
    decision = _guard(tmp_path, asking).before_call(_call("issue_refund"))
    assert decision.action is GuardAction.REQUIRE_APPROVAL
    assert (decision.policy_id, decision.reason) == ("first-ask", "ask first")
    assert decision.awaiting_approval == ("first-ask", "second-ask")


def test_a_non_boolean_result_stops_when_on_error_blocks(tmp_path: Path) -> None:
    text = """\
version: 1
policy_set: default
policies:
  - id: number
    severity: high
    scope: tool_call
    when: "1"
    action: block
"""
    decision = _guard(tmp_path, text).before_call(_call("lookup_order", {"note": _HIDDEN}))
    assert decision.action is GuardAction.BLOCK
    (check,) = decision.checks
    assert check["agenttrust.policy.result"] == "error"
    assert "agenttrust.policy.error" in check
    assert _HIDDEN not in str(decision.checks)


def test_no_policies_means_no_guards() -> None:
    assert create_guards((), Path()) == ()


def test_a_project_with_policies_loads_its_guard(tmp_path: Path) -> None:
    root = tmp_path
    (root / "policies").mkdir()
    (root / "policies" / "default.yaml").write_text(_SET, encoding="utf-8")
    (root / "agenttrust.yaml").write_text(
        "version: 1\nproject: demo\nagent:\n  name: support\n  entrypoint: app.main:run\n"
        "  model: {provider: anthropic, name: small-model}\npolicies:\n  - policies/default.yaml\n",
        encoding="utf-8",
    )
    project = load_project_or_raise(root, LoadOptions(environ={}, dotenv=False))
    assert project.hashes is not None
    refs = tuple(
        PolicySetRef(name=name, config_hash=project.hashes.policy_sets[name], path=loaded.path)
        for name, loaded in project.policy_sets.items()
    )
    (guard,) = create_guards(refs, project.root)
    assert guard.before_call(_call("issue_refund")).policy_id == "first"


_ANSWERS = """\
version: 1
policy_set: default
policies:
  - id: noted
    severity: low
    scope: tool_result
    when: "true"
    action: log
  - id: masked
    severity: medium
    scope: tool_result
    match: {tool: lookup_order}
    when: "contains_pii(result)"
    action: redact
  - id: also-masked
    severity: medium
    scope: tool_result
    match: {tool: lookup_order}
    when: "result.missing > 0"
    action: redact
  - id: withheld
    severity: high
    scope: tool_result
    match: {tool: lookup_order}
    when: "has(result.secret)"
    action: block
    message: the answer holds a secret
  - id: second-block
    severity: high
    scope: tool_result
    match: {tool: lookup_order}
    when: "has(result.secret)"
    action: block
  - id: before
    severity: high
    scope: tool_call
    match: {tool: lookup_order}
    when: "true"
    action: log
"""


def _ids(decision: GuardDecision) -> list[tuple[JsonValue, JsonValue]]:
    return [
        (check["agenttrust.policy.id"], check["agenttrust.policy.result"])
        for check in decision.checks
    ]


def test_after_the_call_only_tool_result_policies_run(tmp_path: Path) -> None:
    decision = _guard(tmp_path, _ANSWERS).after_call(_call("send_email"), {"ok": True}, None)
    assert decision.allowed
    assert not decision.redacted
    assert _ids(decision) == [("noted", "violation")]


def test_a_redact_rewrites_and_an_error_fails_closed_into_redacting(tmp_path: Path) -> None:
    answer: JsonValue = {"email": "ada@example.com", "n": 1}
    decision = _guard(tmp_path, _ANSWERS).after_call(_call("lookup_order"), answer, None)
    assert decision.allowed
    assert decision.redacted
    assert decision.replacement == {"email": "[REDACTED:email]", "n": 1}
    assert answer == {"email": "ada@example.com", "n": 1}
    assert decision.policy_id == "masked"
    assert _ids(decision) == [
        ("noted", "violation"),
        ("masked", "violation"),
        ("also-masked", "error"),
        ("withheld", "pass"),
        ("second-block", "pass"),
    ]


def test_a_block_wins_over_a_redact_and_names_the_first_block(tmp_path: Path) -> None:
    decision = _guard(tmp_path, _ANSWERS).after_call(
        _call("lookup_order"), {"email": "ada@example.com", "secret": "x"}, None
    )
    assert decision.action is GuardAction.BLOCK
    assert decision.policy_id == "withheld"
    assert decision.reason == "the answer holds a secret"
    assert not decision.redacted


def test_a_clean_answer_passes_untouched(tmp_path: Path) -> None:
    clean = """\
version: 1
policy_set: default
policies:
  - id: masked
    severity: medium
    scope: tool_result
    when: "contains_pii(result) || error != null"
    action: redact
"""
    guard = _guard(tmp_path, clean)
    decision = guard.after_call(_call("lookup_order"), {"n": 1}, None)
    assert decision.allowed
    assert not decision.redacted
    assert _ids(decision) == [("masked", "pass")]
    failed = guard.after_call(_call("lookup_order"), None, "not found")
    assert failed.redacted
    assert failed.replacement is None


_FINAL = """\
version: 1
policy_set: default
env:
  limit: 2
policies:
  - id: noted
    severity: low
    scope: final_output
    when: "true"
    action: warn
  - id: masked
    severity: medium
    scope: final_output
    when: "contains_pii(output)"
    action: redact
  - id: too-busy
    severity: high
    scope: final_output
    when: "counters.tool_calls > env.limit || count_calls(trace.tool_calls, 'issue_refund') > 0"
    action: block
    message: the agent did too much
  - id: by-role
    severity: high
    scope: final_output
    when: "user.role == 'guest' && output.text.contains('internal')"
    action: block
  - id: on-calls
    severity: low
    scope: tool_call
    when: "true"
    action: log
  - id: on-steps
    severity: low
    scope: step
    when: "anything.goes"
    action: log
"""


def _output_guard(root: Path, text: str = _FINAL) -> OutputGuard:
    guard = _guard(root, text)
    assert isinstance(guard, OutputGuard)
    return guard


def _answer(
    text: str | None,
    data: JsonValue = None,
    *,
    history: tuple[ToolCallRecord, ...] = (),
    user: dict[str, JsonValue] | None = None,
) -> OutputInfo:
    return OutputInfo(
        output={"text": text, "data": data},
        history=history,
        user=user or {},
        model=ModelUsage(calls=1, tokens=10, cost_usd=0.01),
    )


def test_only_final_output_policies_decide_on_the_answer(tmp_path: Path) -> None:
    decision = _output_guard(tmp_path).check_output(_answer("all done", {"n": 1}))
    assert decision.allowed
    assert not decision.redacted
    assert _ids(decision) == [
        ("noted", "violation"),
        ("masked", "pass"),
        ("too-busy", "pass"),
        ("by-role", "pass"),
    ]


def test_a_redact_rewrites_the_text_and_the_data(tmp_path: Path) -> None:
    answer = _answer("write to ada@example.com", {"cc": ["bob@example.com"], "n": 1})
    decision = _output_guard(tmp_path).check_output(answer)
    assert decision.allowed
    assert decision.redacted
    assert decision.policy_id == "masked"
    assert decision.replacement == {
        "text": "write to [REDACTED:email]",
        "data": {"cc": ["[REDACTED:email]"], "n": 1},
    }
    assert answer.output["text"] == "write to ada@example.com"


def test_the_whole_trial_decides_and_a_block_wins(tmp_path: Path) -> None:
    calls = tuple(ToolCallRecord(tool="lookup_order") for _ in range(3))
    busy = _output_guard(tmp_path).check_output(_answer("ada@example.com", history=calls))
    assert busy.action is GuardAction.BLOCK
    assert busy.policy_id == "too-busy"
    assert busy.reason == "the agent did too much"
    assert not busy.redacted

    stopped = tuple(ToolCallRecord(tool="lookup_order", blocked=True) for _ in range(3))
    assert _output_guard(tmp_path).check_output(_answer("ok", history=stopped)).allowed

    refund = (ToolCallRecord(tool="issue_refund"),)
    assert _output_guard(tmp_path).check_output(_answer("ok", history=refund)).policy_id == (
        "too-busy"
    )


def test_the_user_reaches_the_answer_policies(tmp_path: Path) -> None:
    guard = _output_guard(tmp_path)
    guest = guard.check_output(_answer("internal notes", user={"role": "guest"}))
    assert guest.policy_id == "by-role"
    assert guard.check_output(_answer("internal notes", user={"role": "agent"})).allowed


def test_without_answer_policies_the_answer_is_not_evaluated(tmp_path: Path) -> None:
    decision = _output_guard(tmp_path, _ANSWERS).check_output(_answer("ada@example.com"))
    assert decision == GuardDecision()
