"""SuiteFile, CaseSpec, MockRule and Expectation."""

from __future__ import annotations

import copy
from typing import Any

import pytest
from pydantic import TypeAdapter, ValidationError

from agenttrust_core.models.config import (
    CaseSpec,
    Expectation,
    LlmJudgeExpectation,
    MockRule,
    SuiteFile,
)
from agenttrust_core.models.enums import Severity, ToolMode

EXPECTATION_TYPES = ["tool_called", "requires_before", "max_tool_calls", "expr", "llm_judge"]
CASE: dict[str, Any] = {"id": "case-1", "input": {"messages": [{"role": "user", "content": "hi"}]}}


def _suite(*cases: dict[str, Any]) -> dict[str, Any]:
    return {"version": 1, "suite": "functional", "cases": list(cases or [CASE])}


def test_reference_suite_validates(suite_data: dict[str, Any]) -> None:
    suite = SuiteFile.model_validate(suite_data)
    case = suite.cases[0]
    assert case.id == "refund-happy-path"
    assert case.severity is Severity.HIGH
    assert case.tools.mode is ToolMode.MOCK
    assert [e.type for e in case.expectations] == EXPECTATION_TYPES
    assert case.tools.mocks["verify_identity"][0].return_ == {"verified": True}
    assert case.fixtures == {"orders": "fixtures/orders.json"}


def test_suite_roundtrips(suite_data: dict[str, Any]) -> None:
    suite = SuiteFile.model_validate(suite_data)
    assert SuiteFile.model_validate_json(suite.model_dump_json()) == suite


def test_case_defaults() -> None:
    case = CaseSpec.model_validate(CASE)
    assert case.severity is Severity.MEDIUM
    assert case.repeat is None
    assert case.tags == ()
    assert case.tools.mode is None
    assert case.tools.mocks == {}
    assert case.expectations == ()


def test_suite_needs_at_least_one_case() -> None:
    with pytest.raises(ValidationError):
        SuiteFile.model_validate({"version": 1, "suite": "functional", "cases": []})


def test_case_ids_are_unique_within_a_suite() -> None:
    with pytest.raises(ValidationError, match="more than once"):
        SuiteFile.model_validate(_suite(CASE, CASE))


def test_case_needs_at_least_one_message() -> None:
    with pytest.raises(ValidationError):
        CaseSpec.model_validate({"id": "case-1", "input": {"messages": []}})


def test_message_role_is_restricted() -> None:
    case = copy.deepcopy(CASE)
    case["input"]["messages"][0]["role"] = "developer"
    with pytest.raises(ValidationError):
        CaseSpec.model_validate(case)


def test_unknown_case_field_rejected() -> None:
    with pytest.raises(ValidationError) as exc_info:
        CaseSpec.model_validate({**CASE, "expectation": []})
    assert exc_info.value.errors()[0]["type"] == "extra_forbidden"


# ---------------------------------------------------------------- MockRule


def test_mock_rule_return_alias_reads_and_serializes() -> None:
    rule = MockRule.model_validate({"when": {"order_id": "123"}, "return": {"ok": True}})
    assert rule.return_ == {"ok": True}
    assert rule.model_dump(by_alias=True)["return"] == {"ok": True}
    assert "return" in rule.model_dump()  # aliases are the default on output
    assert '"return":' in rule.model_dump_json()
    assert MockRule.model_validate_json(rule.model_dump_json()) == rule


def test_mock_rule_accepts_python_name() -> None:
    assert MockRule(return_={"ok": True}).return_ == {"ok": True}


@pytest.mark.parametrize(
    "data",
    [
        {"return": {"ok": True}, "error": "timeout"},
        {"when": {"order_id": "123"}},
        {},
        {"return": None},
    ],
)
def test_mock_rule_needs_exactly_one_of_return_or_error(data: dict[str, Any]) -> None:
    with pytest.raises(ValidationError, match="exactly one"):
        MockRule.model_validate(data)


def test_mock_rule_with_error_only() -> None:
    assert MockRule.model_validate({"error": "upstream timeout"}).return_ is None


# ---------------------------------------------------------------- Expectation


ADAPTER: TypeAdapter[Any] = TypeAdapter(Expectation)


def test_unknown_expectation_type_lists_valid_types() -> None:
    with pytest.raises(ValidationError) as exc_info:
        ADAPTER.validate_python({"type": "tool_caled", "tool": "lookup_order"})
    message = str(exc_info.value)
    assert exc_info.value.errors()[0]["type"] == "union_tag_invalid"
    for valid in EXPECTATION_TYPES:
        assert valid in message


def test_expectation_without_type_rejected() -> None:
    with pytest.raises(ValidationError) as exc_info:
        ADAPTER.validate_python({"tool": "lookup_order"})
    assert exc_info.value.errors()[0]["type"] == "union_tag_not_found"


@pytest.mark.parametrize(
    "data",
    [
        {"type": "max_tool_calls", "value": -1},
        {"type": "expr", "expr": ""},
        {"type": "llm_judge", "rubric": "r.md", "threshold": 1.5},
        {"type": "llm_judge", "rubric": "/abs/r.md", "threshold": 0.5},
        {"type": "requires_before", "tool": "issue_refund"},
        {"type": "tool_called", "tool": "lookup_order", "args": {}},
    ],
)
def test_expectation_fields_are_validated(data: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        ADAPTER.validate_python(data)


def test_llm_judge_defaults_to_default_judge() -> None:
    expectation = ADAPTER.validate_python({"type": "llm_judge", "rubric": "r.md", "threshold": 0.8})
    assert isinstance(expectation, LlmJudgeExpectation)
    assert expectation.judge == "default"
