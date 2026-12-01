"""The tracer: OTel JSON spans the core can read, reproducible IDs and size limits."""

from __future__ import annotations

import asyncio
import itertools
import json
import logging
from typing import Any

import pytest
from sdk_helpers import TracedTrial

from agenttrust.contract import JsonValue
from agenttrust.tracing import (
    ARGS_LIMIT_BYTES,
    ATTRIBUTE_LIMIT_BYTES,
    DROPPED_ATTRIBUTE,
    MAX_SPAN_BYTES,
    MESSAGE_LIMIT_CHARS,
    STATUS_ERROR,
    STATUS_OK,
    TRUNCATED_ATTRIBUTE,
    Tracer,
)
from agenttrust_core.models.execution import MAX_MESSAGE_BYTES, SpanMessage
from agenttrust_core.models.trajectory import StepKind, Trajectory


def _attributes(span: dict[str, Any]) -> dict[str, Any]:
    attributes: dict[str, Any] = span["attributes"]
    return attributes


def test_spans_form_a_trajectory(caplog: pytest.LogCaptureFixture) -> None:
    trial = TracedTrial()
    with trial.tracer.span("agent.run", {"agenttrust.trial_id": trial.trial_id}) as root:
        with trial.tracer.span(
            "tool.call",
            {"agenttrust.tool.name": "lookup_order", "agenttrust.tool.args": {"order_id": "1"}},
        ) as call:
            call.set("agenttrust.tool.result", {"status": "shipped"})
        with trial.tracer.span("framework.internal"):
            pass
    assert [span["name"] for span in trial.spans] == [
        "tool.call",
        "framework.internal",
        "agent.run",
    ]
    with caplog.at_level(logging.WARNING):
        trajectory = Trajectory.from_spans(trial.jsonl())
    assert not caplog.records
    assert [step.kind for step in trajectory.steps] == [StepKind.AGENT, StepKind.TOOL]
    tool_step = trajectory.tool_calls[0]
    assert tool_step.parent_span_id == root.span_id
    assert (tool_step.tool, tool_step.args, tool_step.result) == (
        "lookup_order",
        {"order_id": "1"},
        {"status": "shipped"},
    )
    assert "parentSpanId" not in trial.named("agent.run")[0]
    assert trial.named("agent.run")[0]["status"] == {"code": STATUS_OK}


def test_ids_are_reproducible() -> None:
    first, second, other = TracedTrial(), TracedTrial(), TracedTrial(trial_id="trl_other")
    for trial in (first, second, other):
        with trial.tracer.span("agent.run"), trial.tracer.span("agent.step"):
            pass
    ids = [[(span["traceId"], span["spanId"]) for span in trial.spans] for trial in (first, second)]
    assert ids[0] == ids[1]
    assert {span["spanId"] for span in other.spans}.isdisjoint(
        span["spanId"] for span in first.spans
    )
    assert [len(str(first.spans[0][key])) for key in ("traceId", "spanId")] == [32, 16]


def test_times_come_from_the_clock() -> None:
    spans: list[dict[str, JsonValue]] = []
    ticks = itertools.count(1_000)
    tracer = Tracer("trl_1", spans.append, clock_ns=lambda: next(ticks))
    with tracer.span("agent.run"):
        pass
    assert (spans[0]["startTimeUnixNano"], spans[0]["endTimeUnixNano"]) == ("1000", "1001")


def test_an_exception_fails_the_span_and_passes_through() -> None:
    trial = TracedTrial()
    with pytest.raises(ValueError, match="boom"), trial.tracer.span("agent.run"):
        raise ValueError("boom")
    assert trial.spans[0]["status"] == {"code": STATUS_ERROR, "message": "ValueError: boom"}


@pytest.mark.parametrize(
    ("error", "message"),
    [
        (KeyError(), "KeyError"),
        ("blocked by policy", "blocked by policy"),
        ("x" * 3000, "x" * MESSAGE_LIMIT_CHARS),
    ],
)
def test_fail_messages(error: BaseException | str, message: str) -> None:
    trial = TracedTrial()
    with trial.tracer.span("tool.call") as span:
        span.fail(error)
    assert trial.spans[0]["status"] == {"code": STATUS_ERROR, "message": message}


def test_ended_spans_and_the_marker_are_read_only() -> None:
    trial = TracedTrial()
    with (
        trial.tracer.span("tool.call") as span,
        pytest.raises(ValueError, match="is set by the tracer"),
    ):
        span.set(TRUNCATED_ATTRIBUTE, [])
    with pytest.raises(RuntimeError, match=r"span 'tool\.call' already ended"):
        span.set("agenttrust.tool.result", 1)


def test_values_that_are_not_json_are_kept_as_repr() -> None:
    trial = TracedTrial()
    with trial.tracer.span("tool.call") as span:
        span.set("agenttrust.tool.result", {1, 2})
        span.set("agenttrust.tool.error", object)
        span.set("agenttrust.tool.error", "fixed")
    attributes = _attributes(trial.spans[0])
    assert attributes["agenttrust.tool.result"] == "{1, 2}"
    assert attributes["agenttrust.tool.error"] == "fixed"
    assert attributes[TRUNCATED_ATTRIBUTE] == ["agenttrust.tool.result"]


def test_large_attributes_are_truncated() -> None:
    trial = TracedTrial()
    big = "x" * (ATTRIBUTE_LIMIT_BYTES + 10)
    with trial.tracer.span("tool.call") as span:
        span.set("agenttrust.tool.result", big)
        span.set("agenttrust.tool.args", {"body": "y" * (ATTRIBUTE_LIMIT_BYTES * 2)})
    attributes = _attributes(trial.spans[0])
    result = attributes["agenttrust.tool.result"]
    assert result.endswith("bytes truncated]")
    assert len(result.encode()) < ATTRIBUTE_LIMIT_BYTES + 100
    assert attributes["agenttrust.tool.args"] == {"body": "y" * (ATTRIBUTE_LIMIT_BYTES * 2)}
    assert attributes[TRUNCATED_ATTRIBUTE] == ["agenttrust.tool.result"]

    with trial.tracer.span("tool.call") as span:
        span.set("agenttrust.tool.args", {"body": "é" * ARGS_LIMIT_BYTES})
    args = _attributes(trial.spans[1])["agenttrust.tool.args"]
    assert isinstance(args, str)
    assert args.startswith('{"body":"éé')
    assert len(args.encode()) < ARGS_LIMIT_BYTES + 100


@pytest.mark.parametrize(
    ("count", "key", "size"),
    [
        (1100, "attribute", 1000),  # emptying the largest attributes is enough
        (30_000, "a-rather-long-attribute-name", 1),  # emptying would make them longer
        (4000, "k" * 300, 100),  # every attribute emptied, and the keys alone are too much
    ],
)
def test_every_span_fits_in_a_protocol_message(count: int, key: str, size: int) -> None:
    trial = TracedTrial()
    with trial.tracer.span("agent.run") as span:
        for number in range(count):
            span.set(f"{key}.{number}", "v" * size)
    record = trial.spans[0]
    compact = json.dumps(record, ensure_ascii=False, separators=(",", ":"))
    assert len(compact.encode()) <= MAX_SPAN_BYTES
    assert len(SpanMessage(span=record).model_dump_json().encode()) <= MAX_MESSAGE_BYTES
    attributes = _attributes(record)
    if count == 1100:
        assert 0 < len(attributes[TRUNCATED_ATTRIBUTE]) < count
    else:  # even emptied they do not fit: the span says how many it lost
        assert attributes == {DROPPED_ATTRIBUTE: count}


def test_concurrent_tasks_keep_their_parents() -> None:
    trial = TracedTrial()

    async def task(name: str) -> None:
        with trial.tracer.span("agent.step", {"name": name}):
            await asyncio.sleep(0)
            with trial.tracer.span("tool.call", {"name": name}):
                await asyncio.sleep(0)

    async def agent() -> None:
        with trial.tracer.span("agent.run"):
            await asyncio.gather(task("a"), task("b"))

    asyncio.run(agent())
    by_id = {span["spanId"]: span for span in trial.spans}
    root = trial.named("agent.run")[0]
    for call in trial.named("tool.call"):
        parent = by_id[call["parentSpanId"]]
        assert parent["name"] == "agent.step"
        assert _attributes(parent)["name"] == _attributes(call)["name"]
        assert parent["parentSpanId"] == root["spanId"]


def test_spans_of_another_tracer_are_not_parents() -> None:
    first, second = TracedTrial(), TracedTrial(trial_id="trl_second")
    with first.tracer.span("agent.run"):
        assert second.tracer.current() is None
        with second.tracer.span("agent.run"):
            pass
    assert "parentSpanId" not in second.spans[0]


def test_an_open_span_is_recorded_once_with_its_parent() -> None:
    records: list[dict[str, Any]] = []
    tracer = Tracer("trl_open", records.append)
    with tracer.span("agent.run") as root:
        opened = tracer.begin("agent.step", {"agenttrust.step.name": "agent"})
        with tracer.span("tool.call") as inner:
            pass
    opened.end(RuntimeError("node broke"))
    opened.end()
    step = records[-1]
    assert [record["name"] for record in records] == ["tool.call", "agent.run", "agent.step"]
    assert step["parentSpanId"] == root.span_id
    assert records[0]["parentSpanId"] == root.span_id  # not a child of the open span
    assert inner.parent_id == root.span_id
    assert step["status"] == {"code": 2, "message": "RuntimeError: node broke"}
