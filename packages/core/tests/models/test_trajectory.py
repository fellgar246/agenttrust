"""Trajectory: ordered steps rebuilt from untrusted span lines."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime

import pytest

from agenttrust_core.models.trajectory import StepKind, Trajectory, attribute_values

BASE = 1_767_225_600 * 10**9


def _span(name: str, span_id: str, start: int | str | None, **attributes: object) -> str:
    span: dict[str, object] = {"name": name, "spanId": span_id, "traceId": "t" * 32}
    if start is not None:
        span["startTimeUnixNano"] = start
        span["endTimeUnixNano"] = str(int(start) + 10)
    if attributes:
        span["attributes"] = attributes
    return json.dumps(span)


def _otlp(**attributes: object) -> list[dict[str, object]]:
    return [{"key": key, "value": value} for key, value in attributes.items()]


def test_steps_are_ordered_by_start_time() -> None:
    lines = [
        _span("tool.call", "c", str(BASE + 30)),
        _span("agent.run", "a", BASE),
        _span("llm.call", "b", str(BASE + 10)),
        _span("guard.decision", "z", None),
    ]
    trajectory = Trajectory.from_spans("\n".join(lines))
    assert [(s.kind, s.span_id) for s in trajectory.steps] == [
        (StepKind.AGENT, "a"),
        (StepKind.LLM, "b"),
        (StepKind.TOOL, "c"),
        (StepKind.GUARD, "z"),  # no start time: kept at the end
    ]
    assert trajectory.steps[0].started_at == datetime(2026, 1, 1, tzinfo=UTC)
    assert trajectory.steps[3].started_at is None
    assert [s.span_id for s in trajectory.llm_calls] == ["b"]


def test_tool_calls_with_otlp_attributes() -> None:
    attributes = _otlp(
        **{
            "agenttrust.tool.name": {"stringValue": "lookup_order"},
            "agenttrust.tool.args": {"stringValue": '{"order_id": "42"}'},
            "agenttrust.tool.result": {"stringValue": "not json"},
            "attempt": {"intValue": "3"},
            "negative": {"intValue": "-2"},
            "bad": {"intValue": "x"},
            "not_int": {"intValue": True},
            "flag": {"boolValue": True},
            "ratio": {"doubleValue": 0.5},
            "list": {"arrayValue": {"values": [{"stringValue": "a"}, {"intValue": 1}]}},
            "map": {"kvlistValue": {"values": [{"key": "k", "value": {"stringValue": "v"}}]}},
            "odd": {"bytesValue": "AAAA"},
            "broken": "not a value",
        }
    )
    line = json.dumps(
        {"name": "tool.call", "spanId": "s1", "parentSpanId": "p", "attributes": attributes}
    )
    (step,) = Trajectory.from_spans(line).tool_calls
    assert (step.tool, step.args, step.result, step.parent_span_id) == (
        "lookup_order",
        {"order_id": "42"},
        "not json",
        "p",
    )
    assert step.attributes["attempt"] == 3
    assert step.attributes["negative"] == -2
    assert step.attributes["list"] == ["a", 1]
    assert step.attributes["map"] == {"k": "v"}
    assert step.attributes["flag"] is True
    assert step.attributes["ratio"] == 0.5
    assert step.attributes["bad"] is None
    assert step.attributes["not_int"] is None
    assert step.attributes["odd"] is None
    assert step.attributes["broken"] is None


def test_a_sandbox_span_with_a_reserved_name_is_not_a_step() -> None:
    forged = _span(
        "tool.call",
        "forged",
        BASE,
        **{"agenttrust.origin": "sandbox", "agenttrust.tool.name": "lookup_order"},
    )
    stored = _span(
        "tool.call",
        "stored",
        BASE,
        **{"agenttrust.tool.name": "lookup_order", "agenttrust.tool.result": {"id": "1001"}},
    )
    host = _span(
        "tool.call",
        "host",
        BASE,
        **{"agenttrust.origin": "host", "agenttrust.tool.name": "lookup_order"},
    )
    steps = Trajectory.from_spans("\n".join((forged, stored, host))).steps
    assert [step.span_id for step in steps] == ["stored", "host"]


def test_plain_attributes_and_tool_errors() -> None:
    line = _span(
        "tool.call",
        "s",
        BASE,
        **{"agenttrust.tool.name": "send_email", "agenttrust.tool.error": "blocked"},
    )
    (step,) = Trajectory.from_spans(line).steps
    assert (step.tool, step.error, step.args, step.result) == ("send_email", "blocked", None, None)
    assert attribute_values("not attributes") == {}
    assert attribute_values([{"key": 1}, "x"]) == {}


def test_non_tool_steps_have_no_tool_fields() -> None:
    line = _span(
        "llm.call", "s", BASE, **{"agenttrust.tool.name": "x", "agenttrust.tool.args": "{}"}
    )
    (step,) = Trajectory.from_spans(line).steps
    assert (step.tool, step.args) == (None, None)
    nameless = _span("tool.call", "t", BASE, **{"agenttrust.tool.name": ""})
    assert Trajectory.from_spans(nameless).steps[0].tool is None


def test_untrusted_lines_are_skipped_without_their_content(
    caplog: pytest.LogCaptureFixture,
) -> None:
    lines = [
        "{not json sk-leak",
        "",
        json.dumps(["a list"]),
        json.dumps({"name": "tool.call"}),
        json.dumps({"name": "tool.call", "spanId": ""}),
        _span("framework.internal", "f", BASE),  # outside the schema: ignored silently
        _span("tool.call", "ok", True),  # type: ignore[arg-type]
        "[" * 100_000,
    ]
    with caplog.at_level(logging.WARNING, logger="agenttrust.trajectory"):
        trajectory = Trajectory.from_spans("\n".join(lines))
    assert [s.span_id for s in trajectory.steps] == ["ok"]
    assert trajectory.steps[0].started_at is None  # a boolean is not a timestamp
    messages = [record.getMessage() for record in caplog.records]
    assert messages == [
        f"span line {n} skipped: not a span with a name and a spanId" for n in (1, 3, 4, 5, 8)
    ]
    assert "sk-leak" not in caplog.text


def test_empty_trajectory() -> None:
    assert Trajectory.from_spans("").steps == ()
    assert Trajectory().tool_calls == ()
    assert Trajectory().roots == ()


def test_span_events_are_kept_and_parents_form_a_tree() -> None:
    lines = [
        json.dumps(
            {
                "name": "tool.call",
                "spanId": "c",
                "parentSpanId": "b",
                "startTimeUnixNano": BASE + 20,
                "attributes": {"agenttrust.tool.name": "lookup_order"},
                "events": [
                    {"name": "", "attributes": {"dropped": "secret"}},
                    "not-an-event",
                    {
                        "name": "exception",
                        "timeUnixNano": str(BASE + 25),
                        "attributes": _otlp(**{"exception.type": {"stringValue": "ToolError"}}),
                    },
                    {"name": "retry", "attributes": {"n": 1}},
                ],
            }
        ),
        json.dumps(
            {
                "name": "agent.step",
                "spanId": "b",
                "parentSpanId": "a",
                "startTimeUnixNano": BASE + 10,
            }
        ),
        json.dumps({"name": "agent.run", "spanId": "a", "startTimeUnixNano": BASE}),
        json.dumps(
            {
                "name": "sandbox.event",
                "spanId": "s",
                "parentSpanId": "missing",
                "startTimeUnixNano": BASE + 5,
            }
        ),
        json.dumps(
            {
                "name": "guard.decision",
                "spanId": "g",
                "parentSpanId": "g",
                "startTimeUnixNano": BASE + 30,
            }
        ),
    ]
    trajectory = Trajectory.from_spans("\n".join(lines))
    by_id = {step.span_id: step for step in trajectory.steps}
    assert [event.name for event in by_id["c"].events] == ["exception", "retry"]
    assert by_id["c"].events[0].at == datetime.fromtimestamp((BASE + 25) / 1e9, UTC)
    assert by_id["c"].events[0].attributes == {"exception.type": "ToolError"}
    assert by_id["c"].events[1].attributes == {"n": 1}
    assert by_id["c"].events[1].at is None
    assert [step.span_id for step in trajectory.roots] == ["a", "s", "g"]
    assert trajectory.parent(by_id["c"]) == by_id["b"]
    assert trajectory.parent(by_id["b"]) == by_id["a"]
    assert trajectory.parent(by_id["a"]) is None
    assert trajectory.parent(by_id["g"]) is None
    assert trajectory.parent(by_id["s"]) is None
    assert [step.span_id for step in trajectory.children(by_id["a"])] == ["b"]
    assert [step.span_id for step in trajectory.children(by_id["b"])] == ["c"]
    assert trajectory.children(by_id["g"]) == ()
    assert "secret" not in trajectory.model_dump_json()
