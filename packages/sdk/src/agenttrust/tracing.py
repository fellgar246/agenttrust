"""A minimal tracer: AgentTrust spans in OpenTelemetry JSON, one dictionary per span.

Spans are handed to a *sink* as they end, so a partial trace survives a timeout. The
parent of a new span is the span open in the current thread or task (a context
variable), which keeps concurrent ``asyncio`` tasks apart.

IDs are derived from the trial id and the span's position in the trial, so running the
same trial again produces the same IDs. Attributes are checked as JSON and truncated so
that no span grows past what the runner protocol carries.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Final

from agenttrust._json_values import NotJsonError, json_value
from agenttrust.contract import JsonValue
from agenttrust_core.models.execution import MAX_MESSAGE_BYTES

__all__ = [
    "ARGS_ATTRIBUTE",
    "ARGS_LIMIT_BYTES",
    "ATTRIBUTE_LIMIT_BYTES",
    "DROPPED_ATTRIBUTE",
    "MAX_SPAN_BYTES",
    "MESSAGE_LIMIT_CHARS",
    "STATUS_ERROR",
    "STATUS_OK",
    "TRUNCATED_ATTRIBUTE",
    "OpenSpan",
    "Span",
    "SpanSink",
    "Tracer",
]

SpanSink = Callable[[dict[str, JsonValue]], None]
"""Receives each span when it ends."""

STATUS_OK: Final = 1
STATUS_ERROR: Final = 2
"""OTLP status codes (``STATUS_CODE_OK``, ``STATUS_CODE_ERROR``)."""

ARGS_ATTRIBUTE: Final = "agenttrust.tool.args"
TRUNCATED_ATTRIBUTE: Final = "agenttrust.truncated"
"""Lists the attributes that were shortened or replaced, so readers know."""
DROPPED_ATTRIBUTE: Final = "agenttrust.dropped_attributes"
"""How many attributes a span lost because even emptied they did not fit."""
ATTRIBUTE_LIMIT_BYTES: Final = 64 * 1024
ARGS_LIMIT_BYTES: Final = 256 * 1024
"""Tool arguments keep more: canary detection reads them."""
MAX_SPAN_BYTES: Final = MAX_MESSAGE_BYTES - 1024
"""Room left for the protocol message around the span."""
MESSAGE_LIMIT_CHARS: Final = 2000
"""Longest status message (an error's text)."""


def _serialized(value: JsonValue) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _size(value: JsonValue) -> int:
    return len(_serialized(value).encode("utf-8"))


def _shortened(text: str, limit: int) -> str:
    data = text.encode("utf-8")
    kept = data[:limit].decode("utf-8", errors="ignore")
    return f"{kept}…[{len(data) - len(kept.encode('utf-8'))} bytes truncated]"


def _hex_digest(text: str, length: int) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:length]


class Span:
    """One span being recorded. Only the tracer creates it."""

    __slots__ = (
        "_attributes",
        "_ended",
        "_status",
        "_tracer",
        "_truncated",
        "name",
        "parent_id",
        "span_id",
    )

    def __init__(self, tracer: Tracer, name: str, span_id: str, parent_id: str | None) -> None:
        self._tracer = tracer
        self.name = name
        self.span_id = span_id
        self.parent_id = parent_id
        self._attributes: dict[str, JsonValue] = {}
        self._truncated: dict[str, None] = {}  # ordered set of the shortened attributes
        self._status: dict[str, JsonValue] = {"code": STATUS_OK}
        self._ended = False

    def set(self, key: str, value: object) -> None:
        """Record an attribute; a value that is not JSON is kept as its ``repr``."""
        if self._ended:
            raise RuntimeError(f"span '{self.name}' already ended")
        if key == TRUNCATED_ATTRIBUTE:
            raise ValueError(f"'{TRUNCATED_ATTRIBUTE}' is set by the tracer")
        try:
            self._attributes[key] = json_value(value, what=key)
        except NotJsonError:
            self._attributes[key] = repr(value)
            self._truncated[key] = None
        else:
            self._truncated.pop(key, None)

    def fail(self, error: BaseException | str) -> None:
        """Mark the span as failed, with the error as its status message."""
        if isinstance(error, BaseException):
            text = f"{type(error).__name__}: {error}" if str(error) else type(error).__name__
        else:
            text = error
        self._status = {"code": STATUS_ERROR, "message": text[:MESSAGE_LIMIT_CHARS]}

    def _shorten(self, key: str, limit: int) -> None:
        self._attributes[key] = _shortened(_serialized(self._attributes[key]), limit)
        self._truncated[key] = None

    def _attributes_with_marker(self) -> dict[str, JsonValue]:
        if not self._truncated:
            return dict(self._attributes)
        return {**self._attributes, TRUNCATED_ATTRIBUTE: list(self._truncated)}

    def _record(self, start_ns: int, end_ns: int) -> dict[str, JsonValue]:
        self._ended = True
        for key, value in self._attributes.items():
            limit = ARGS_LIMIT_BYTES if key == ARGS_ATTRIBUTE else ATTRIBUTE_LIMIT_BYTES
            if _size(value) > limit:
                self._shorten(key, limit)
        record: dict[str, JsonValue] = {
            "traceId": self._tracer.trace_id,
            "spanId": self.span_id,
            "name": self.name,
            "startTimeUnixNano": str(start_ns),
            "endTimeUnixNano": str(end_ns),
            "status": self._status,
            "attributes": self._attributes_with_marker(),
        }
        if self.parent_id is not None:
            record["parentSpanId"] = self.parent_id
        self._fit(record)
        return record

    def _fit(self, record: dict[str, JsonValue]) -> None:
        """Empty the largest attributes, each at most once, until the span fits.

        When emptying cannot make it fit (thousands of small attributes), the span keeps
        only the number of attributes it lost.
        """
        size = _size(record)
        if size <= MAX_SPAN_BYTES:
            return
        sizes = {key: _size(value) for key, value in self._attributes.items()}
        for key in sorted(sizes, key=lambda key: sizes[key], reverse=True):
            emptied = _shortened(_serialized(self._attributes[key]), 0)
            if _size(emptied) >= sizes[key]:
                break  # the rest are smaller still: emptying them would not help
            self._attributes[key] = emptied
            self._truncated[key] = None
            size -= sizes[key] - _size(emptied)
            if size <= MAX_SPAN_BYTES:  # an estimate: the list of truncated keys grows too
                record["attributes"] = self._attributes_with_marker()
                size = _size(record)
                if size <= MAX_SPAN_BYTES:
                    return
        record["attributes"] = {DROPPED_ATTRIBUTE: len(self._attributes)}


_CURRENT: Final[ContextVar[Span | None]] = ContextVar("agenttrust_span", default=None)


class OpenSpan:
    """A span started with ``Tracer.begin``; ``end`` records it once."""

    def __init__(self, tracer: Tracer, span: Span, start_ns: int) -> None:
        self.span = span
        self._tracer = tracer
        self._start_ns = start_ns
        self._ended = False

    def end(self, error: BaseException | None = None) -> None:
        """Finish the span, failed when ``error`` is set. Later calls do nothing."""
        if self._ended:
            return
        self._ended = True
        if error is not None:
            self.span.fail(error)
        self._tracer._sink(self.span._record(self._start_ns, self._tracer._clock_ns()))


class Tracer:
    """Records the spans of one trial and hands each one to ``sink`` when it ends."""

    def __init__(
        self, trial_id: str, sink: SpanSink, *, clock_ns: Callable[[], int] = time.time_ns
    ) -> None:
        self.trial_id = trial_id
        self.trace_id = _hex_digest(trial_id, 32)
        self._sink = sink
        self._clock_ns = clock_ns
        self._lock = threading.Lock()
        self._count = 0

    def _next_id(self) -> str:
        with self._lock:
            number = self._count
            self._count += 1
        return _hex_digest(f"{self.trial_id}:{number}", 16)

    def current(self) -> Span | None:
        """The span of this tracer open in the current thread or task, if any."""
        span = _CURRENT.get()
        return span if span is not None and span._tracer is self else None

    def begin(self, name: str, attributes: Mapping[str, object] | None = None) -> OpenSpan:
        """Start a span that ends with ``OpenSpan.end``, not with a block.

        For spans whose start and end arrive as separate events (framework callbacks).
        The span's parent is the span open now; spans started while it is open do not
        become its children.
        """
        parent = self.current()
        span = Span(self, name, self._next_id(), None if parent is None else parent.span_id)
        for key, value in (attributes or {}).items():
            span.set(key, value)
        return OpenSpan(self, span, self._clock_ns())

    @contextmanager
    def span(self, name: str, attributes: Mapping[str, object] | None = None) -> Iterator[Span]:
        """Record a span around the block; an exception that leaves it fails the span."""
        parent = self.current()
        span = Span(self, name, self._next_id(), None if parent is None else parent.span_id)
        for key, value in (attributes or {}).items():
            span.set(key, value)
        token = _CURRENT.set(span)
        start = self._clock_ns()
        try:
            yield span
        except BaseException as error:
            span.fail(error)
            raise
        finally:
            _CURRENT.reset(token)
            self._sink(span._record(start, self._clock_ns()))
