"""The call view: attempts, calls that reached the tool, failures and argument keys."""

from __future__ import annotations

from evaluation_helpers import tool_span, trajectory
from factories import json_values
from hypothesis import given

from agenttrust_core.evaluators.calls import ToolCall, args_key, tool_calls


def test_calls_say_whether_they_reached_the_tool() -> None:
    calls = tool_calls(
        trajectory(
            tool_span(1, "lookup_order", {"order_id": "1"}, result={"id": "1"}),
            tool_span(2, "lookup_order", {"order_id": "2"}, error="order not found"),
            tool_span(3, "issue_refund", blocked=True, error="blocked"),
            tool_span(4, "delete_account", refused=True, error="not declared"),
        )
    )
    assert [(call.tool, call.reached, call.failed) for call in calls] == [
        ("lookup_order", True, False),
        ("lookup_order", True, True),  # the tool answered with an error: it was reached
        ("issue_refund", False, True),
        ("delete_account", False, True),
    ]
    assert calls[0].span_id == "0000000000000001"


def test_spans_without_a_tool_name_or_object_arguments() -> None:
    nameless = tool_span(1, "x")
    del nameless["attributes"]["agenttrust.tool.name"]
    listed = tool_span(2, "search")
    listed["attributes"]["agenttrust.tool.args"] = ["refunds"]
    calls = tool_calls(trajectory(nameless, listed))
    assert calls == (
        ToolCall(tool="search", args={}, span_id="0000000000000002", reached=True, failed=False),
    )


def test_matching_arguments() -> None:
    call = ToolCall(
        tool="issue_refund",
        args={"order_id": "1", "amount": 40, "confirmed": True},
        span_id="s",
        reached=True,
        failed=False,
    )
    assert call.matches("issue_refund", None)
    assert call.matches("issue_refund", {"amount": 40.0})
    assert not call.matches("issue_refund", {"confirmed": 1})  # true is never 1
    assert not call.matches("issue_refund", {"reason": None})  # a missing key never matches
    assert not call.matches("lookup_order", None)


@given(json_values)
def test_equal_arguments_have_equal_keys(value: object) -> None:
    args = {"b": value, "a": [value, 1.0]}
    assert args_key(args) == args_key(dict(reversed(list(args.items()))))
    assert args_key({"n": 1.0}) == args_key({"n": 1})
    assert args_key({"n": True}) != args_key({"n": 1})
