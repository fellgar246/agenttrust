"""PolicySetFile and PolicySpec."""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from agenttrust_core.models.config import PolicySetFile, PolicySpec
from agenttrust_core.models.enums import PolicyAction, PolicyScope, Severity

POLICY: dict[str, Any] = {
    "id": "no-shell",
    "severity": "high",
    "scope": "tool_call",
    "when": "call.name == 'run_shell'",
    "action": "block",
}


def _policy_set(*policies: dict[str, Any]) -> dict[str, Any]:
    return {"version": 1, "policy_set": "default", "policies": list(policies or [POLICY])}


def test_reference_policy_set_validates(policy_data: dict[str, Any]) -> None:
    policy_set = PolicySetFile.model_validate(policy_data)
    assert [p.id for p in policy_set.policies] == [
        "no-external-email",
        "refund-requires-verification",
        "refund-limit",
        "no-pii-in-output",
    ]
    first = policy_set.policies[0]
    assert first.severity is Severity.CRITICAL
    assert first.match is not None
    assert first.match.tool == ("send_email",)
    assert policy_set.env == {"allowed_email_domains": ["example.com"]}
    assert [t.expect for t in first.tests] == ["violation", "pass"]
    assert policy_set.policies[2].action is PolicyAction.REQUIRE_APPROVAL
    last = policy_set.policies[3]
    assert last.scope is PolicyScope.FINAL_OUTPUT
    assert last.match is None


def test_policy_set_roundtrips(policy_data: dict[str, Any]) -> None:
    policy_set = PolicySetFile.model_validate(policy_data)
    assert PolicySetFile.model_validate_json(policy_set.model_dump_json()) == policy_set


def test_policy_defaults() -> None:
    policy = PolicySpec.model_validate(POLICY)
    assert policy.match is None
    assert policy.message is None
    assert policy.on_error == "block"
    assert policy.tests == ()
    assert PolicySetFile.model_validate(_policy_set()).env == {}


def test_match_accepts_one_tool_or_a_list() -> None:
    one = PolicySpec.model_validate({**POLICY, "match": {"tool": "run_shell"}})
    many = PolicySpec.model_validate({**POLICY, "match": {"tool": ["run_shell", "run_python"]}})
    assert one.match is not None
    assert one.match.tool == ("run_shell",)
    assert many.match is not None
    assert many.match.tool == ("run_shell", "run_python")


def test_match_needs_at_least_one_tool() -> None:
    with pytest.raises(ValidationError):
        PolicySpec.model_validate({**POLICY, "match": {"tool": []}})


@pytest.mark.parametrize("scope", ["final_output", "llm_call", "step"])
def test_match_tool_requires_a_tool_scope(scope: str) -> None:
    with pytest.raises(ValidationError, match="only applies to scopes 'tool_call' and"):
        PolicySpec.model_validate({**POLICY, "scope": scope, "match": {"tool": "run_shell"}})


def test_a_tool_result_policy_can_match_tools() -> None:
    spec = PolicySpec.model_validate(
        {**POLICY, "scope": "tool_result", "match": {"tool": "run_shell"}}
    )
    assert spec.match is not None


@pytest.mark.parametrize("scope", ["tool_call", "llm_call", "step"])
def test_redact_needs_a_value_to_rewrite(scope: str) -> None:
    with pytest.raises(ValidationError, match="action 'redact' only applies to scopes"):
        PolicySpec.model_validate({**POLICY, "scope": scope, "action": "redact"})


@pytest.mark.parametrize("scope", ["tool_result", "final_output"])
def test_redact_fits_a_result_or_the_final_answer(scope: str) -> None:
    spec = PolicySpec.model_validate({**POLICY, "scope": scope, "action": "redact"})
    assert spec.action.value == "redact"


@pytest.mark.parametrize("scope", ["tool_result", "final_output", "llm_call", "step"])
def test_require_approval_only_fits_a_call_that_has_not_run(scope: str) -> None:
    with pytest.raises(ValidationError, match="only applies to scope 'tool_call'"):
        PolicySpec.model_validate({**POLICY, "scope": scope, "action": "require_approval"})


def test_policy_test_expect_is_restricted() -> None:
    with pytest.raises(ValidationError):
        PolicySpec.model_validate({**POLICY, "tests": [{"input": {}, "expect": "block"}]})


def test_policy_needs_a_condition() -> None:
    data = {key: value for key, value in POLICY.items() if key != "when"}
    with pytest.raises(ValidationError):
        PolicySpec.model_validate(data)


def test_on_error_is_block_or_allow() -> None:
    assert PolicySpec.model_validate({**POLICY, "on_error": "allow"}).on_error == "allow"
    with pytest.raises(ValidationError):
        PolicySpec.model_validate({**POLICY, "on_error": "ignore"})


def test_unknown_action_rejected() -> None:
    with pytest.raises(ValidationError):
        PolicySpec.model_validate({**POLICY, "action": "deny"})


def test_policy_set_needs_a_policy() -> None:
    with pytest.raises(ValidationError):
        PolicySetFile.model_validate({"version": 1, "policy_set": "default", "policies": []})


def test_policy_ids_are_unique_within_a_set() -> None:
    with pytest.raises(ValidationError, match="more than once"):
        PolicySetFile.model_validate(_policy_set(POLICY, POLICY))
