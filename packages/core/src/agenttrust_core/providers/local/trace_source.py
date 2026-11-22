"""``TraceSource`` over JSON Lines files of OpenTelemetry data."""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import UTC, datetime
from glob import glob
from pathlib import Path
from typing import BinaryIO

from pydantic import JsonValue

from agenttrust_core.logging import get_logger
from agenttrust_core.providers.base import TraceEnvelope

__all__ = ["MAX_LINE_BYTES", "JsonlTraceSource"]

MAX_LINE_BYTES = 10 * 1024 * 1024
"""Longer lines are skipped: trace files are untrusted input."""

_log = get_logger("providers.traces")
_SKIP_CHUNK = 1024 * 1024

type _Span = dict[str, JsonValue]


def _read_lines(stream: BinaryIO, name: str) -> Iterator[tuple[int, bytes]]:
    """Yield ``(line number, line)``, skipping lines longer than ``MAX_LINE_BYTES``."""
    number = 0
    while line := stream.readline(MAX_LINE_BYTES + 1):
        number += 1
        if len(line) > MAX_LINE_BYTES:
            while line and not line.endswith(b"\n"):  # discard the rest of the line
                line = stream.readline(_SKIP_CHUNK)
            _log.warning("%s:%d: skipped a line longer than %d bytes", name, number, MAX_LINE_BYTES)
            continue
        yield number, line


def _spans_of(document: JsonValue) -> list[_Span] | None:
    """Spans of one line: an OTLP export request or a single span; ``None`` if neither.

    Spans inside ``resourceSpans`` keep their context under ``resource`` and ``scope``.
    """
    if not isinstance(document, dict):
        return None
    if "resourceSpans" not in document:
        return [document] if "traceId" in document else None
    spans: list[_Span] = []
    resource_spans = document["resourceSpans"]
    for resource in resource_spans if isinstance(resource_spans, list) else []:
        if not isinstance(resource, dict):
            continue
        scope_spans = resource.get("scopeSpans")
        for scope in scope_spans if isinstance(scope_spans, list) else []:
            members = scope.get("spans") if isinstance(scope, dict) else None
            if not isinstance(scope, dict) or not isinstance(members, list):
                continue
            found = {"resource": resource.get("resource"), "scope": scope.get("scope")}
            context = {key: value for key, value in found.items() if value is not None}
            spans.extend({**span, **context} for span in members if isinstance(span, dict))
    return spans


def _end_time(spans: list[_Span]) -> datetime | None:
    """Latest end (or start) time of the spans, from OTLP nanosecond timestamps."""
    latest: int | None = None
    for span in spans:
        for field in ("endTimeUnixNano", "startTimeUnixNano"):
            raw = span.get(field)
            if isinstance(raw, int | str) and str(raw).isdigit():
                latest = max(latest or 0, int(raw))
                break
    return None if latest is None else datetime.fromtimestamp(latest / 1e9, UTC)


class JsonlTraceSource:
    """Traces from files with one OpenTelemetry JSON object per line.

    Each line is either an OTLP/JSON export request (``{"resourceSpans": [...]}``) or a
    single span (an object with ``traceId``). Spans are grouped into one envelope per
    ``traceId`` and file, in order of first appearance; files are read in path order.

    ``received_at`` is the latest span end time of the trace, or the file's
    modification time when no span carries a timestamp.

    The files are untrusted: invalid JSON, objects that are not spans, spans without a
    ``traceId`` and lines over ``MAX_LINE_BYTES`` are skipped with a warning that
    names the file and line, never the content.
    """

    def __init__(self, id: str, path_glob: str, *, root: Path | None = None) -> None:
        if not id:
            raise ValueError("a trace source needs an id")
        self._id = id
        self._pattern = str(root / path_glob) if root is not None else path_glob

    @property
    def id(self) -> str:
        return self._id

    def __repr__(self) -> str:
        return f"JsonlTraceSource({self._id!r}, {self._pattern!r})"

    def _files(self) -> list[Path]:
        # glob.glob, not Path.glob: the pattern may be absolute.
        matches = glob(self._pattern, recursive=True)  # noqa: PTH207
        return sorted(Path(match) for match in matches)

    def _traces_in(self, path: Path) -> Iterator[TraceEnvelope]:
        traces: dict[str, list[_Span]] = {}
        with path.open("rb") as stream:
            for number, line in _read_lines(stream, str(path)):
                if not line.strip():
                    continue
                try:
                    spans = _spans_of(json.loads(line))
                except (ValueError, RecursionError):
                    spans = None
                if spans is None:
                    _log.warning("%s:%d: skipped a line that is not OTel JSON", path, number)
                    continue
                for span in spans:
                    trace_id = span.get("traceId")
                    if not isinstance(trace_id, str) or not trace_id:
                        _log.warning("%s:%d: skipped a span without traceId", path, number)
                        continue
                    traces.setdefault(trace_id, []).append(span)
        modified = datetime.fromtimestamp(path.stat().st_mtime, UTC)
        for trace_id, spans in traces.items():
            yield TraceEnvelope(
                source_id=self._id,
                trace_id=trace_id,
                received_at=_end_time(spans) or modified,
                spans=tuple(spans),
            )

    def iter_traces(
        self,
        *,
        since: datetime | None = None,
        until: datetime | None = None,
        limit: int | None = None,
    ) -> Iterator[TraceEnvelope]:
        if limit is not None and limit <= 0:
            return
        count = 0
        for path in self._files():
            if not path.is_file():
                continue
            for envelope in self._traces_in(path):
                if since is not None and envelope.received_at < since:
                    continue
                if until is not None and envelope.received_at >= until:
                    continue
                yield envelope
                count += 1
                if limit is not None and count >= limit:
                    return
