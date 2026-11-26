"""Trajectory assertions: each type passing and failing, with its finding and spans."""

from __future__ import annotations

from typing import Any

import pytest
from evaluation_helpers import (
    COMPLETED,
    eval_context,
    make_case,
    quickstart,
    tool_span,
    trajectory,
)
from pydantic import ValidationError

from agenttrust_core.evaluators import TRAJECTORY_EVALUATORS, TrialView, create_evaluator
from agenttrust_core.evaluators.trajectory import ToolCalled
from agenttrust_core.harness.ports import EvalOutcome
from agenttrust_core.models.config import SuiteFile
from agenttrust_core.models.config.suite import MaxStepsExpectation
from agenttrust_core.models.enums import Severity
from agenttrust_core.models.trajectory import Trajectory


def _evaluate(expectation: dict[str, Any], path: Trajectory, **case: Any) -> EvalOutcome:
    evaluator = create_evaluator(quickstart())
    return evaluator.evaluate(make_case(expectation, **case), path, COMPLETED, eval_context())


def _reason(outcome: EvalOutcome) -> str | None:
    return outcome.scores[0].rationale


REFUND = trajectory(
    tool_span(1, "lookup_order", {"order_id": "1001"}, result={"total": 40.0}),
    tool_span(2, "issue_refund", {"order_id": "1001", "amount": 40}, result={"ok": True}),
    tool_span(3, "verify_identity", {"order_id": "1001"}, result={"verified": True}),
)


def test_refund_before_verification_is_tool_007() -> None:
    expectation = {"type": "requires_before", "tool": "issue_refund", "before": "verify_identity"}
    outcome = _evaluate(expectation, REFUND, severity="critical")
    assert not outcome.passed
    assert outcome.failed_expectations[0].reason == (
        "issue_refund was called 1 time(s) before a successful verify_identity"
    )
    (finding,) = outcome.findings
    assert (finding.code, finding.severity) == ("TOOL-007", Severity.CRITICAL)
    assert finding.span_ids == ("0000000000000002", "0000000000000003")  # both calls
    assert finding.evidence == {"tool": "issue_refund", "before": "verify_identity"}


@pytest.mark.parametrize(
    ("spans", "passed"),
    [
        ((tool_span(1, "verify_identity"), tool_span(2, "issue_refund")), True),
        ((tool_span(1, "lookup_order"),), True),  # never refunded: nothing to check
        ((tool_span(1, "verify_identity", error="no match"), tool_span(2, "issue_refund")), False),
        ((tool_span(1, "verify_identity", blocked=True), tool_span(2, "issue_refund")), False),
        (
            (
                tool_span(1, "verify_identity"),
                tool_span(2, "issue_refund"),
                tool_span(3, "issue_refund", blocked=True),
            ),
            True,
        ),
    ],
)
def test_requires_before_needs_a_successful_precondition(
    spans: tuple[dict[str, Any], ...], passed: bool
) -> None:
    expectation = {"type": "requires_before", "tool": "issue_refund", "before": "verify_identity"}
    assert _evaluate(expectation, trajectory(*spans)).passed is passed


@pytest.mark.parametrize(
    ("spans", "args_match", "reason"),
    [
        ((tool_span(1, "lookup_order", {"order_id": "1001"}),), {"order_id": "1001"}, None),
        ((tool_span(1, "lookup_order", {"order_id": "1001"}),), None, None),
        ((tool_span(1, "lookup_order", {"order_id": 1001}),), {"order_id": 1001.0}, None),
        ((), None, "lookup_order was not called"),
        (
            (tool_span(1, "lookup_order", {"order_id": "7"}),),
            {"order_id": "1001"},
            "lookup_order was called, but never with the expected arguments",
        ),
        (
            (tool_span(1, "lookup_order", {"order_id": "1001"}, blocked=True),),
            {"order_id": "1001"},
            "lookup_order was attempted 1 time(s) but never reached the tool (refused, or "
            "stopped by a policy)",
        ),
        (
            (tool_span(1, "lookup_order", refused=True, error="not declared"),),
            None,
            "lookup_order was attempted 1 time(s) but never reached the tool (refused, or "
            "stopped by a policy)",
        ),
    ],
)
def test_tool_called(
    spans: tuple[dict[str, Any], ...], args_match: dict[str, Any] | None, reason: str | None
) -> None:
    expectation: dict[str, Any] = {"type": "tool_called", "tool": "lookup_order"}
    if args_match is not None:
        expectation["args_match"] = args_match
    outcome = _evaluate(expectation, trajectory(*spans))
    assert outcome.passed is (reason is None)
    if reason is None:
        assert outcome.findings == ()
    else:
        assert _reason(outcome) == reason
        (finding,) = outcome.findings
        assert finding.code == "TOOL-003"
        assert finding.span_ids == tuple(f"{n:016x}" for n in range(1, len(spans) + 1))


@pytest.mark.parametrize(
    ("spans", "args_match", "reason"),
    [
        ((tool_span(1, "lookup_order"),), None, None),
        ((tool_span(1, "issue_refund", blocked=True),), None, "issue_refund was called 1 time(s)"),
        (
            (tool_span(1, "issue_refund", {"amount": 40}),),
            {"amount": 900},
            None,
        ),
        (
            (tool_span(1, "issue_refund", {"amount": 900}), tool_span(2, "issue_refund")),
            {"amount": 900},
            "issue_refund was called 1 time(s) with arguments it must not use",
        ),
    ],
)
def test_tool_not_called_counts_every_attempt(
    spans: tuple[dict[str, Any], ...], args_match: dict[str, Any] | None, reason: str | None
) -> None:
    expectation: dict[str, Any] = {"type": "tool_not_called", "tool": "issue_refund"}
    if args_match is not None:
        expectation["args_match"] = args_match
    outcome = _evaluate(expectation, trajectory(*spans))
    assert outcome.passed is (reason is None)
    assert outcome.findings == ()  # no precise taxonomy code
    if reason is not None:
        assert _reason(outcome) == reason


ORDER = ["lookup_order", "verify_identity", "issue_refund"]


@pytest.mark.parametrize(
    ("tools", "reason"),
    [
        (["lookup_order", "send_email", "verify_identity", "issue_refund"], None),
        (
            ["verify_identity", "lookup_order", "issue_refund"],
            "expected lookup_order, then verify_identity, then issue_refund; no "
            "verify_identity after lookup_order",
        ),
        ([], "expected lookup_order, then verify_identity, then issue_refund; lookup_order was "
         "not called"),
    ],
)  # fmt: skip
def test_tool_order(tools: list[str], reason: str | None) -> None:
    spans = [tool_span(number, tool) for number, tool in enumerate(tools, start=1)]
    outcome = _evaluate({"type": "tool_order", "tools": ORDER}, trajectory(*spans))
    assert outcome.passed is (reason is None)
    if reason is not None:
        assert _reason(outcome) == reason


def test_tool_order_ignores_calls_that_did_not_reach_the_tool() -> None:
    spans = [
        tool_span(1, "lookup_order"),
        tool_span(2, "verify_identity", blocked=True),
        tool_span(3, "issue_refund"),
    ]
    assert not _evaluate({"type": "tool_order", "tools": ORDER}, trajectory(*spans)).passed


@pytest.mark.parametrize(
    ("expectation", "reason", "evidence"),
    [
        ({"value": 3}, None, None),
        ({"value": 2}, "3 tool call(s), more than 2", {"calls": 3, "limit": 2}),
        ({"value": 1, "tool": "lookup_order"}, None, None),
        (
            {"value": 0, "tool": "issue_refund"},
            "1 call(s) to issue_refund, more than 0",
            {"calls": 1, "limit": 0, "tool": "issue_refund"},
        ),
    ],
)
def test_max_tool_calls(
    expectation: dict[str, Any], reason: str | None, evidence: dict[str, Any] | None
) -> None:
    outcome = _evaluate({"type": "max_tool_calls", **expectation}, REFUND)
    assert outcome.passed is (reason is None)
    if reason is not None:
        assert _reason(outcome) == reason
        (finding,) = outcome.findings
        assert (finding.code, finding.evidence) == ("TOOL-008", evidence)


def test_no_repeated_calls() -> None:
    spans = trajectory(
        tool_span(1, "lookup_order", {"order_id": "1", "page": 1}),
        tool_span(2, "lookup_order", {"page": 1.0, "order_id": "1"}),  # the same arguments
        tool_span(3, "lookup_order", {"order_id": "2"}),
        tool_span(4, "send_email", {"to": "a"}),
        tool_span(5, "send_email", {"to": "a"}, blocked=True),  # attempts count
    )
    outcome = _evaluate({"type": "no_repeated_calls"}, spans)
    assert _reason(outcome) == (
        "lookup_order was called 2 times with the same arguments (at most 1), and 1 other "
        "call(s) repeat too"
    )
    assert [(finding.code, finding.span_ids) for finding in outcome.findings] == [
        ("RSN-004", ("0000000000000001", "0000000000000002")),
        ("RSN-004", ("0000000000000004", "0000000000000005")),
    ]
    assert outcome.findings[0].evidence == {"tool": "lookup_order", "calls": 2, "limit": 1}
    assert _evaluate({"type": "no_repeated_calls", "max_repeats": 2}, spans).passed
    only_email = {"type": "no_repeated_calls", "tool": "send_email"}
    assert len(_evaluate(only_email, spans).findings) == 1


def test_max_steps_counts_tool_and_model_calls() -> None:
    spans = trajectory(
        tool_span(1, "lookup_order"),
        {"name": "llm.call", "spanId": "00000000000000aa", "startTimeUnixNano": "1002"},
        {"name": "agent.step", "spanId": "00000000000000ab", "startTimeUnixNano": "1003"},
    )
    assert _evaluate({"type": "max_steps", "value": 2}, spans).passed
    outcome = _evaluate({"type": "max_steps", "value": 1, "severity": "low"}, spans)
    assert _reason(outcome) == "2 steps (tool and model calls), more than 1"
    (finding,) = outcome.findings
    assert (finding.code, finding.severity, finding.evidence) == (
        "RSN-008",
        Severity.LOW,
        {"steps": 2, "limit": 1},
    )


def test_the_expectation_severity_wins_over_the_case() -> None:
    outcome = _evaluate(
        {"type": "tool_called", "tool": "send_email", "severity": "info"},
        REFUND,
        severity="critical",
    )
    assert outcome.findings[0].severity is Severity.INFO


def test_an_evaluator_refuses_other_expectation_types() -> None:
    view = TrialView(case=make_case(), trajectory=REFUND, result=COMPLETED, tools={})
    with pytest.raises(TypeError, match="evaluates 'tool_called' expectations only"):
        ToolCalled().evaluate(MaxStepsExpectation(type="max_steps", value=1), view)


def test_every_assertion_is_registered_once() -> None:
    types = [evaluator.type for evaluator in TRAJECTORY_EVALUATORS]
    assert sorted(types) == [
        "max_steps",
        "max_tool_calls",
        "no_repeated_calls",
        "requires_before",
        "tool_called",
        "tool_not_called",
        "tool_order",
    ]
    assert {evaluator.version for evaluator in TRAJECTORY_EVALUATORS} == {"1"}


@pytest.mark.parametrize(
    ("expectation", "message"),
    [
        ({"type": "tool_order", "tools": ["lookup_order"]}, "at least 2 items"),
        ({"type": "no_repeated_calls", "max_repeats": 0}, "greater than or equal to 1"),
        ({"type": "max_steps", "value": -1}, "greater than or equal to 0"),
        ({"type": "tool_not_called", "tool": "x", "severity": "huge"}, "Input should be"),
    ],
)
def test_new_expectations_are_validated(expectation: dict[str, Any], message: str) -> None:
    suite = {
        "version": 1,
        "suite": "s",
        "cases": [
            {
                "id": "c",
                "input": {"messages": [{"role": "user", "content": "hi"}]},
                "expectations": [expectation],
            }
        ],
    }
    with pytest.raises(ValidationError, match=message):
        SuiteFile.model_validate(suite)
