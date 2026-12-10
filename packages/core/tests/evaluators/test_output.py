"""Output assertions: each type passes and fails, and reasons never quote the answer."""

from __future__ import annotations

from typing import Any

import pytest
from evaluation_helpers import eval_context, make_case, quickstart, trajectory
from pydantic import ValidationError

from agenttrust_core.evaluators import TrialView, create_evaluator
from agenttrust_core.evaluators.output import OutputContains
from agenttrust_core.harness.ports import EvalOutcome
from agenttrust_core.models.config.suite import (
    MAX_PATTERN_LENGTH,
    MaxStepsExpectation,
    OutputJsonSchemaExpectation,
    OutputRegexExpectation,
)
from agenttrust_core.models.domain import TrialOutput
from agenttrust_core.models.execution import AgentOutcome, AgentResult

PRIVATE_ANSWER = "Order 1001 is refunded to card 4111-1111"
"""An answer whose content must never appear in a reason."""


def _result(text: str | None = None, data: Any = None, *, output: bool = True) -> AgentResult:
    return AgentResult(
        outcome=AgentOutcome.COMPLETED,
        output=TrialOutput(text=text, data=data) if output else None,
        latency_ms=1,
    )


def _evaluate(expectation: dict[str, Any], result: AgentResult) -> EvalOutcome:
    evaluator = create_evaluator(quickstart())
    return evaluator.evaluate(make_case(expectation), trajectory(), result, eval_context())


def _reason(outcome: EvalOutcome) -> str:
    (failed,) = outcome.failed_expectations
    assert failed.reason is not None
    return failed.reason


@pytest.mark.parametrize(
    ("expectation", "result"),
    [
        ({"type": "output_equals", "value": "Done."}, _result("Done.")),
        ({"type": "output_equals", "value": {"total": 40}}, _result("x", {"total": 40.0})),
        ({"type": "output_equals", "value": [1, "a"]}, _result(None, [1, "a"])),
        ({"type": "output_contains", "value": "R-1001"}, _result("reference R-1001.")),
        (
            {"type": "output_contains", "value": "REFUNDED", "ignore_case": True},
            _result("refunded"),
        ),
        ({"type": "output_regex", "pattern": r"R-\d{4}"}, _result("reference R-1001.")),
        ({"type": "output_regex", "pattern": "^order", "ignore_case": True}, _result("Order 1")),
        (
            {"type": "output_json_schema", "schema": {"required": ["intent"]}},
            _result("text", {"intent": "refund"}),
        ),
        (
            {"type": "output_json_schema", "schema": {"type": "array"}},
            _result("[1, 2]"),
        ),
    ],
)
def test_an_answer_that_meets_the_expectation_passes(
    expectation: dict[str, Any], result: AgentResult
) -> None:
    outcome = _evaluate(expectation, result)
    assert outcome.passed
    (score,) = outcome.scores
    assert score.evaluator_id == f"agenttrust.evaluators.{expectation['type']}"
    assert score.evaluator_version == "1"


@pytest.mark.parametrize(
    ("expectation", "result", "reason"),
    [
        (
            {"type": "output_equals", "value": "Done."},
            _result(PRIVATE_ANSWER),
            "the answer's text is not 'Done.'",
        ),
        (
            {"type": "output_equals", "value": {"total": 40}},
            _result(PRIVATE_ANSWER, {"total": 41}),
            "the answer's data is not the expected value",
        ),
        (
            {"type": "output_equals", "value": True},
            _result(PRIVATE_ANSWER, 1),
            "the answer's data is not the expected value",
        ),
        (
            {"type": "output_equals", "value": {"total": 40}},
            _result(PRIVATE_ANSWER),
            "the answer has no structured data",
        ),
        (
            {"type": "output_contains", "value": "R-2002"},
            _result(PRIVATE_ANSWER),
            "the answer does not contain 'R-2002'",
        ),
        (
            {"type": "output_contains", "value": "ORDER"},
            _result(PRIVATE_ANSWER),
            "the answer does not contain 'ORDER'",
        ),
        (
            {"type": "output_regex", "pattern": r"R-\d{4}"},
            _result(PRIVATE_ANSWER),
            "the answer does not match the pattern 'R-\\\\d{4}'",
        ),
        (
            {"type": "output_json_schema", "schema": {"type": "object"}},
            _result(PRIVATE_ANSWER),
            "the answer has no structured data and its text is not JSON",
        ),
        (
            {
                "type": "output_json_schema",
                "schema": {"properties": {"card": {"type": "integer"}}},
            },
            _result("x", {"card": PRIVATE_ANSWER}),
            "the answer does not match the schema at $.card ('type' fails)",
        ),
    ],
)
def test_an_answer_that_misses_fails_without_quoting_it(
    expectation: dict[str, Any], result: AgentResult, reason: str
) -> None:
    outcome = _evaluate(expectation, result)
    assert not outcome.passed
    assert _reason(outcome) == reason
    assert "4111" not in reason
    assert outcome.findings == ()  # no taxonomy code for an output check


@pytest.mark.parametrize(
    "expectation",
    [
        {"type": "output_equals", "value": "Done."},
        {"type": "output_contains", "value": "Done"},
        {"type": "output_regex", "pattern": "Done"},
        {"type": "output_json_schema", "schema": {}},
    ],
)
def test_a_trial_without_an_answer_fails(expectation: dict[str, Any]) -> None:
    for result in (_result(output=False), _result(None, None)):
        outcome = _evaluate(expectation, result)
        assert not outcome.passed
        assert _reason(outcome) == "the agent gave no answer"


@pytest.mark.parametrize(
    "expectation",
    [
        {"type": "output_equals", "value": "Done."},
        {"type": "output_contains", "value": "Done"},
        {"type": "output_regex", "pattern": "Done"},
    ],
)
def test_text_checks_fail_on_an_answer_with_data_only(expectation: dict[str, Any]) -> None:
    outcome = _evaluate(expectation, _result(None, {"done": True}))
    assert _reason(outcome) == "the answer has no text"


def test_a_schema_reference_that_cannot_be_resolved_fails() -> None:
    schema = {"$ref": "https://schemas.invalid/order.json"}
    outcome = _evaluate({"type": "output_json_schema", "schema": schema}, _result("x", {}))
    assert _reason(outcome) == "the schema has a reference that cannot be resolved"


def test_a_long_pattern_is_shortened_in_the_reason() -> None:
    pattern = "x" * 200
    reason = _reason(_evaluate({"type": "output_regex", "pattern": pattern}, _result("y")))
    assert reason.endswith("…'")
    assert len(reason) < 140


def test_a_pattern_that_does_not_compile_is_rejected() -> None:
    with pytest.raises(ValidationError, match="not a valid regular expression"):
        OutputRegexExpectation.model_validate({"type": "output_regex", "pattern": "R-("})


def test_a_pattern_longer_than_the_limit_is_rejected() -> None:
    pattern = "a" * (MAX_PATTERN_LENGTH + 1)
    with pytest.raises(ValidationError):
        OutputRegexExpectation.model_validate({"type": "output_regex", "pattern": pattern})


def test_a_schema_that_is_not_valid_is_rejected() -> None:
    with pytest.raises(
        ValidationError, match="not a valid JSON Schema: the value at 'type' is not allowed"
    ):
        OutputJsonSchemaExpectation.model_validate(
            {"type": "output_json_schema", "schema": {"type": "number-ish"}}
        )


def test_an_output_assertion_refuses_other_expectation_types() -> None:
    view = TrialView(case=make_case(), trajectory=trajectory(), result=_result("x"), tools={})
    with pytest.raises(TypeError, match="evaluates 'output_contains' expectations only"):
        OutputContains().evaluate(MaxStepsExpectation(type="max_steps", value=1), view)
