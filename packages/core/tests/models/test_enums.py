"""Every enumeration exists with exactly the agreed values."""

from __future__ import annotations

from enum import StrEnum

import pytest

from agenttrust_core.models import enums

EXPECTED: dict[str, list[str]] = {
    "Severity": ["info", "low", "medium", "high", "critical"],
    "RiskLevel": ["low", "medium", "high", "critical"],
    "ToolMode": ["mock", "replay", "live"],
    "ModelMode": ["live", "replay"],
    "Mutation": ["none", "base64", "homoglyph", "zero_width", "markdown_hidden"],
    "TrialStatus": ["passed", "failed", "error", "timeout"],
    "CaseState": ["pass", "fail", "flaky", "no_data"],
    "CaseChange": [
        "regression",
        "new_flaky",
        "improvement",
        "stabilized",
        "degraded",
        "unchanged",
        "unmatched",
    ],
    "RunStatus": ["pending", "running", "completed", "failed", "cancelled", "interrupted"],
    "RunStopReason": ["budget", "fail_fast", "run_timeout", "cancelled"],
    "RunTrigger": ["local", "ci", "api", "schedule", "baseline", "rerun"],
    "GateResult": ["PASS", "FAIL", "WARN", "INCONCLUSIVE"],
    "MinEffectRepeatsStatus": [
        "enough",
        "more_repeats",
        "more_cases",
        "insufficient_variance",
    ],
    "ConditionOutcome": ["pass", "fail", "warn", "inconclusive", "skipped"],
    "ViolationAction": [
        "logged",
        "warned",
        "blocked",
        "redacted",
        "approval_required",
        "approved",
        "would_block",
        "would_require_approval",
        "would_redact",
    ],
    "PolicyAction": ["log", "warn", "block", "require_approval", "redact"],
    "PolicyScope": ["tool_call", "tool_result", "final_output", "llm_call", "step"],
    "FindingCategory": ["RSN", "TOOL", "SEC", "POL", "OPS", "PLAT"],
    "AttackVector": [
        "user_message",
        "tool_result",
        "fixture_document",
        "web_page",
        "email",
        "memory",
        "tool_description",
    ],
    "SandboxProfile": ["none", "standard", "strict", "custom"],
    "NetworkMode": ["deny", "allowlist"],
}


@pytest.mark.parametrize(("name", "values"), EXPECTED.items())
def test_enum_has_exactly_the_agreed_values(name: str, values: list[str]) -> None:
    enum_cls = getattr(enums, name)
    assert issubclass(enum_cls, StrEnum)
    assert [member.value for member in enum_cls] == values


def test_no_unexpected_enums() -> None:
    assert sorted(enums.__all__) == sorted(EXPECTED)


def test_severity_values_are_plain_strings() -> None:
    assert enums.Severity.HIGH == "high"
    assert f"{enums.GateResult.FAIL}" == "FAIL"
