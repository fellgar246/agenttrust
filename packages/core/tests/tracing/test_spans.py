"""Host spans: deterministic ids, origin, and parenting."""

from __future__ import annotations

import pytest

from agenttrust_core.tracing.spans import (
    HOST_ORIGIN,
    ORIGIN_ATTRIBUTE,
    TRUNCATED_ATTRIBUTE,
    HostSpan,
    HostSpans,
    hex_digest,
)

TRIAL = "trl_host"


def _writer() -> tuple[HostSpans, list[dict[str, object]]]:
    records: list[dict[str, object]] = []
    clock = iter(range(10, 100))
    spans = HostSpans(TRIAL, clock_ns=lambda: next(clock), sink=records.append)
    return spans, records


def test_ids_are_deterministic_and_parented() -> None:
    spans, records = _writer()
    spans.finish(spans.open("llm.call", parent_span_id="runner-1"))
    spans.finish(spans.open("tool.call"))
    assert [record["spanId"] for record in records] == [
        hex_digest(f"{TRIAL}:host:0", 16),
        hex_digest(f"{TRIAL}:host:1", 16),
    ]
    assert records[0]["traceId"] == hex_digest(TRIAL, 32)
    assert records[0]["parentSpanId"] == "runner-1"
    assert "parentSpanId" not in records[1]
    assert records[0]["attributes"][ORIGIN_ATTRIBUTE] == HOST_ORIGIN  # type: ignore[index]


def test_a_second_writer_of_the_trial_gets_its_own_ids() -> None:
    host, output = HostSpans(TRIAL), HostSpans(TRIAL, stream="output")
    first = host.finish(host.open("policy.check"))
    later = output.finish(output.open("policy.check"))
    assert later["spanId"] == hex_digest(f"{TRIAL}:output:0", 16)
    assert later["spanId"] != first["spanId"]
    assert later["traceId"] == first["traceId"]


def test_origin_cannot_be_overwritten() -> None:
    spans, records = _writer()
    opened = spans.open("llm.call", {ORIGIN_ATTRIBUTE: "sandbox", "gen_ai.request.model": "m"})
    opened.set(ORIGIN_ATTRIBUTE, "sandbox")
    spans.finish(opened)
    assert records[0]["attributes"][ORIGIN_ATTRIBUTE] == HOST_ORIGIN  # type: ignore[index]


def test_the_truncated_marker_is_reserved() -> None:
    spans, _records = _writer()
    opened = spans.open("llm.call")
    with pytest.raises(ValueError, match="is set by the tracer"):
        opened.set(TRUNCATED_ATTRIBUTE, ["gen_ai.prompt"])


def _boom(opened: HostSpan) -> None:
    opened.set("agenttrust.llm.error", "boom")
    raise RuntimeError("boom")


def test_an_exception_fails_the_span() -> None:
    spans, records = _writer()
    with pytest.raises(RuntimeError, match="boom"), spans.span("llm.call") as opened:
        _boom(opened)
    assert records[0]["status"] == {"code": 2, "message": "RuntimeError: boom"}
    assert records[0]["attributes"]["agenttrust.llm.error"] == "boom"  # type: ignore[index]


def test_an_event_keeps_extra_attributes() -> None:
    spans, records = _writer()
    spans.event(
        kind="protocol",
        target="forged_span",
        blocked=True,
        extra={"agenttrust.sandbox.span_name": "tool.call"},
        parent_span_id="runner-1",
    )
    attributes = records[0]["attributes"]
    assert attributes == {  # type: ignore[comparison-overlap]
        ORIGIN_ATTRIBUTE: HOST_ORIGIN,
        "agenttrust.sandbox.kind": "protocol",
        "agenttrust.sandbox.target": "forged_span",
        "agenttrust.sandbox.blocked": True,
        "agenttrust.sandbox.span_name": "tool.call",
    }
    assert records[0]["parentSpanId"] == "runner-1"
    assert records[0]["name"] == "sandbox.event"


def test_capture_collects_the_spans_of_one_thread() -> None:
    spans, records = _writer()
    with spans.capture() as outer:
        spans.finish(spans.open("llm.call"))
        with spans.capture() as inner:
            spans.finish(spans.open("tool.call"))
        assert [record["name"] for record in inner] == ["tool.call"]
    assert [record["name"] for record in outer] == ["llm.call"]
    assert [record["name"] for record in records] == ["llm.call", "tool.call"]
