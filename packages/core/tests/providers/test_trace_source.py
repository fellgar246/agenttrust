"""``JsonlTraceSource``: the shared contract plus untrusted-input handling."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from pathlib import Path

import pytest

from agenttrust_core.providers import TraceSource
from agenttrust_core.providers.local import JsonlTraceSource, trace_source
from agenttrust_core.testing.contracts import CONTRACT_OTLP_DOCUMENTS, TraceSourceContract


def _write_lines(path: Path, documents: list[object]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(d) + "\n" for d in documents), encoding="utf-8")
    return path


class TestJsonlTraceSourceContract(TraceSourceContract):
    @pytest.fixture
    def trace_source(self, tmp_path: Path) -> TraceSource:
        first, second, third = CONTRACT_OTLP_DOCUMENTS
        _write_lines(tmp_path / "traces" / "a.jsonl", [first, second])
        _write_lines(tmp_path / "traces" / "nested" / "b.jsonl", [third])
        return JsonlTraceSource("prod", "traces/**/*.jsonl", root=tmp_path)


def _span(trace_id: str, span_id: str, end_ns: int | None = None) -> dict[str, object]:
    span: dict[str, object] = {"traceId": trace_id, "spanId": span_id, "name": "tool.call"}
    if end_ns is not None:
        span["endTimeUnixNano"] = str(end_ns)
    return span


def test_single_span_lines_are_grouped_by_trace(tmp_path: Path) -> None:
    end = int(datetime(2026, 3, 1, tzinfo=UTC).timestamp()) * 10**9
    _write_lines(
        tmp_path / "spans.jsonl",
        [_span("t1", "a", end), _span("t2", "b"), _span("t1", "c", end + 10**9)],
    )
    envelopes = list(JsonlTraceSource("local", str(tmp_path / "*.jsonl")).iter_traces())
    assert [(e.trace_id, len(e.spans)) for e in envelopes] == [("t1", 2), ("t2", 1)]
    assert envelopes[0].received_at == datetime(2026, 3, 1, 0, 0, 1, tzinfo=UTC)
    modified = datetime.fromtimestamp((tmp_path / "spans.jsonl").stat().st_mtime, UTC)
    assert envelopes[1].received_at == modified  # no timestamps: file time


def test_otlp_spans_keep_resource_and_scope(tmp_path: Path) -> None:
    _write_lines(tmp_path / "t.jsonl", [CONTRACT_OTLP_DOCUMENTS[0]])
    (envelope,) = JsonlTraceSource("s", str(tmp_path / "t.jsonl")).iter_traces()
    span = envelope.spans[0]
    assert isinstance(span, dict)
    assert span["name"] == "agent.run"
    assert span["scope"] == {"name": "agenttrust"}
    assert span["resource"] == {
        "attributes": [{"key": "service.name", "value": {"stringValue": "contract-agent"}}]
    }
    assert envelope.received_at == datetime(2026, 1, 1, 0, 0, 0, 3000, tzinfo=UTC)


def test_invalid_lines_are_skipped_with_a_warning(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    path = tmp_path / "mixed.jsonl"
    lines = [
        json.dumps(_span("t1", "a")),
        "{not json: sk-secret-in-line",
        "",
        "[1, 2, 3]",
        json.dumps({"name": "no trace id"}),
        json.dumps({"traceId": 42, "spanId": "x"}),
        "[" * 100_000 + "]" * 100_000,
        json.dumps(
            {
                "resourceSpans": [
                    "not an object",
                    {"scopeSpans": "not a list"},
                    {"scopeSpans": ["not an object", {"spans": "not a list"}]},
                    {"scopeSpans": [{"spans": ["not a span", _span("t2", "b")]}]},
                ]
            }
        ),
        json.dumps({"resourceSpans": "not a list"}),
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with caplog.at_level(logging.WARNING, logger="agenttrust.providers.traces"):
        envelopes = list(JsonlTraceSource("s", str(path)).iter_traces())
    assert [e.trace_id for e in envelopes] == ["t1", "t2"]
    assert envelopes[1].spans == ({**_span("t2", "b")},)  # no resource or scope to attach
    warnings = [r.getMessage() for r in caplog.records]
    assert warnings == [
        f"{path}:2: skipped a line that is not OTel JSON",
        f"{path}:4: skipped a line that is not OTel JSON",
        f"{path}:5: skipped a line that is not OTel JSON",
        f"{path}:6: skipped a span without traceId",
        f"{path}:7: skipped a line that is not OTel JSON",
    ]
    assert "sk-secret" not in caplog.text


def test_oversized_lines_are_skipped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(trace_source, "MAX_LINE_BYTES", 100)
    monkeypatch.setattr(trace_source, "_SKIP_CHUNK", 16)
    path = tmp_path / "big.jsonl"
    huge = json.dumps({**_span("big", "a"), "attributes": "x" * 500})
    path.write_text(
        "\n".join([json.dumps(_span("t1", "a")), huge, json.dumps(_span("t2", "b")), huge]),
        encoding="utf-8",
    )
    with caplog.at_level(logging.WARNING):
        traces = [e.trace_id for e in JsonlTraceSource("s", str(path)).iter_traces()]
    assert traces == ["t1", "t2"]
    assert [r.getMessage() for r in caplog.records] == [
        f"{path}:2: skipped a line longer than 100 bytes",
        f"{path}:4: skipped a line longer than 100 bytes",
    ]


def test_files_in_path_order_and_directories_ignored(tmp_path: Path) -> None:
    _write_lines(tmp_path / "b.jsonl", [_span("from-b", "1")])
    _write_lines(tmp_path / "a.jsonl", [_span("from-a", "1")])
    (tmp_path / "dir.jsonl").mkdir()
    source = JsonlTraceSource("s", "*.jsonl", root=tmp_path)
    assert [e.trace_id for e in source.iter_traces()] == ["from-a", "from-b"]
    assert [e.trace_id for e in source.iter_traces(limit=1)] == ["from-a"]
    assert list(source.iter_traces(limit=-1)) == []
    assert repr(source) == f"JsonlTraceSource('s', {str(tmp_path / '*.jsonl')!r})"


def test_no_matching_files(tmp_path: Path) -> None:
    assert list(JsonlTraceSource("s", str(tmp_path / "none-*.jsonl")).iter_traces()) == []


def test_id_is_required() -> None:
    with pytest.raises(ValueError, match="needs an id"):
        JsonlTraceSource("", "*.jsonl")


def test_relative_pattern_without_root_uses_the_working_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_lines(tmp_path / "t.jsonl", [_span("t1", "a")])
    monkeypatch.chdir(tmp_path)
    assert [e.trace_id for e in JsonlTraceSource("s", "t.jsonl").iter_traces()] == ["t1"]
