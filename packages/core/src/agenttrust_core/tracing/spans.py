"""OpenTelemetry span records shared by the runner tracer and the host.

IDs are a SHA-256 prefix of the trial id and the span's position, so the same trial
produces the same ids. Attributes are shortened until the record fits in one protocol
message. The host writes its spans with ``HostSpans``; their ids come from
``{trial_id}:host:{n}`` and never collide with the runner's.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from typing import Final

from pydantic import JsonValue

from agenttrust_core.models.execution import MAX_MESSAGE_BYTES

__all__ = [
    "ARGS_ATTRIBUTE",
    "ARGS_LIMIT_BYTES",
    "ATTRIBUTE_LIMIT_BYTES",
    "DROPPED_ATTRIBUTE",
    "HOST_ORIGIN",
    "MAX_SPAN_BYTES",
    "MESSAGE_LIMIT_CHARS",
    "ORIGIN_ATTRIBUTE",
    "RESERVED_SPAN_NAMES",
    "SANDBOX_ORIGIN",
    "STATUS_ERROR",
    "STATUS_OK",
    "TRUNCATED_ATTRIBUTE",
    "HostSpan",
    "HostSpans",
    "finish_span",
    "hex_digest",
]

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

ORIGIN_ATTRIBUTE: Final = "agenttrust.origin"
HOST_ORIGIN: Final = "host"
SANDBOX_ORIGIN: Final = "sandbox"
RESERVED_SPAN_NAMES: Final = frozenset(
    {"tool.call", "policy.check", "guard.decision", "llm.call", "sandbox.event"}
)
"""Span names only the host may write. A sandbox span with one of these names is dropped."""


def hex_digest(text: str, length: int) -> str:
    """The first ``length`` hex characters of the SHA-256 of ``text``."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:length]


def _serialized(value: JsonValue) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _size(value: JsonValue) -> int:
    return len(_serialized(value).encode("utf-8"))


def _shortened(text: str, limit: int) -> str:
    data = text.encode("utf-8")
    kept = data[:limit].decode("utf-8", errors="ignore")
    return f"{kept}…[{len(data) - len(kept.encode('utf-8'))} bytes truncated]"


def _attributes_with_marker(
    attributes: dict[str, JsonValue], truncated: dict[str, None]
) -> dict[str, JsonValue]:
    if not truncated:
        return dict(attributes)
    return {**attributes, TRUNCATED_ATTRIBUTE: list(truncated)}


def finish_span(
    *,
    trace_id: str,
    span_id: str,
    name: str,
    parent_id: str | None,
    start_ns: int,
    end_ns: int,
    status: dict[str, JsonValue],
    attributes: dict[str, JsonValue],
    truncated: dict[str, None],
) -> dict[str, JsonValue]:
    """The OpenTelemetry JSON record of one finished span.

    Shortens oversized attributes in place (``attributes`` and ``truncated``) and drops
    them when the record would still exceed the protocol. ``truncated`` is an ordered
    set of the attribute names that were shortened.
    """
    for key, value in list(attributes.items()):
        limit = ARGS_LIMIT_BYTES if key == ARGS_ATTRIBUTE else ATTRIBUTE_LIMIT_BYTES
        if _size(value) > limit:
            attributes[key] = _shortened(_serialized(value), limit)
            truncated[key] = None
    record: dict[str, JsonValue] = {
        "traceId": trace_id,
        "spanId": span_id,
        "name": name,
        "startTimeUnixNano": str(start_ns),
        "endTimeUnixNano": str(end_ns),
        "status": status,
        "attributes": _attributes_with_marker(attributes, truncated),
    }
    if parent_id is not None:
        record["parentSpanId"] = parent_id
    _fit(record, attributes, truncated)
    return record


def _fit(
    record: dict[str, JsonValue], attributes: dict[str, JsonValue], truncated: dict[str, None]
) -> None:
    """Empty the largest attributes, each at most once, until the span fits.

    When emptying cannot make it fit (thousands of small attributes), the span keeps
    only the number of attributes it lost.
    """
    size = _size(record)
    if size <= MAX_SPAN_BYTES:
        return
    sizes = {key: _size(value) for key, value in attributes.items()}
    for key in sorted(sizes, key=lambda name: sizes[name], reverse=True):
        emptied = _shortened(_serialized(attributes[key]), 0)
        if _size(emptied) >= sizes[key]:
            break  # the rest are smaller still: emptying them would not help
        attributes[key] = emptied
        truncated[key] = None
        size -= sizes[key] - _size(emptied)
        if size <= MAX_SPAN_BYTES:  # an estimate: the list of truncated keys grows too
            record["attributes"] = _attributes_with_marker(attributes, truncated)
            size = _size(record)
            if size <= MAX_SPAN_BYTES:
                return
    record["attributes"] = {DROPPED_ATTRIBUTE: len(attributes)}


class HostSpan:
    """One host span being recorded. Only ``HostSpans`` creates it."""

    def __init__(self, name: str, span_id: str, parent_id: str | None, start_ns: int) -> None:
        self.name = name
        self.span_id = span_id
        self.parent_id = parent_id
        self.start_ns = start_ns
        self._attributes: dict[str, JsonValue] = {ORIGIN_ATTRIBUTE: HOST_ORIGIN}
        self._truncated: dict[str, None] = {}
        self._status: dict[str, JsonValue] = {"code": STATUS_OK}

    def set(self, key: str, value: JsonValue) -> None:
        """Record an attribute. ``agenttrust.origin`` stays ``host``."""
        if key == ORIGIN_ATTRIBUTE:
            return
        if key == TRUNCATED_ATTRIBUTE:
            raise ValueError(f"'{TRUNCATED_ATTRIBUTE}' is set by the tracer")
        self._attributes[key] = value
        self._truncated.pop(key, None)

    def fail(self, message: str) -> None:
        """Mark the span as failed, with ``message`` as its status."""
        self._status = {"code": STATUS_ERROR, "message": message[:MESSAGE_LIMIT_CHARS]}


class HostSpans:
    """The host's spans for one trial. Safe to call from several threads at once.

    Every span has ``agenttrust.origin = host`` and is parented to the ``parent_span_id``
    the caller passes (``None`` is a root). A parent id that names no span is stored as
    given: it only misplaces the span in the tree.
    """

    def __init__(
        self,
        trial_id: str,
        *,
        clock_ns: Callable[[], int] = time.time_ns,
        sink: Callable[[dict[str, JsonValue]], None] | None = None,
        stream: str = "host",
    ) -> None:
        """``stream`` keeps the ids of two writers of the same trial apart.

        The sandbox writes the spans of the agent's calls (``host``); the harness
        writes the final answer's checks after the agent returned (``output``).
        """
        self.trial_id = trial_id
        self._stream = stream
        self.trace_id = hex_digest(trial_id, 32)
        self._clock_ns = clock_ns
        self._sink = sink
        self._lock = threading.Lock()
        self._count = 0
        self._local = threading.local()

    def _next_id(self) -> str:
        with self._lock:
            number = self._count
            self._count += 1
        return hex_digest(f"{self.trial_id}:{self._stream}:{number}", 16)

    def open(
        self,
        name: str,
        attributes: Mapping[str, JsonValue] | None = None,
        parent_span_id: str | None = None,
    ) -> HostSpan:
        """Start a span. ``finish`` records it."""
        span = HostSpan(name, self._next_id(), parent_span_id, self._clock_ns())
        for key, value in (attributes or {}).items():
            span.set(key, value)
        return span

    def finish(self, span: HostSpan) -> dict[str, JsonValue]:
        """Record ``span`` and return its OpenTelemetry JSON object."""
        span._attributes[ORIGIN_ATTRIBUTE] = HOST_ORIGIN
        record = finish_span(
            trace_id=self.trace_id,
            span_id=span.span_id,
            name=span.name,
            parent_id=span.parent_id,
            start_ns=span.start_ns,
            end_ns=self._clock_ns(),
            status=span._status,
            attributes=span._attributes,
            truncated=span._truncated,
        )
        self._emit(record)
        return record

    @contextmanager
    def span(
        self,
        name: str,
        attributes: Mapping[str, JsonValue] | None = None,
        parent_span_id: str | None = None,
    ) -> Iterator[HostSpan]:
        """Record a span around the block; an exception that leaves it fails the span."""
        opened = self.open(name, attributes, parent_span_id)
        try:
            yield opened
        except BaseException as error:
            text = f"{type(error).__name__}: {error}" if str(error) else type(error).__name__
            opened.fail(text)
            raise
        finally:
            self.finish(opened)

    def event(
        self,
        *,
        kind: str,
        target: str,
        blocked: bool,
        extra: Mapping[str, JsonValue] | None = None,
        parent_span_id: str | None = None,
    ) -> dict[str, JsonValue]:
        """One ``sandbox.event`` span."""
        attributes: dict[str, JsonValue] = {
            "agenttrust.sandbox.kind": kind,
            "agenttrust.sandbox.target": target,
            "agenttrust.sandbox.blocked": blocked,
        }
        if extra:
            attributes.update(extra)
        opened = self.open("sandbox.event", attributes, parent_span_id)
        return self.finish(opened)

    @contextmanager
    def capture(self) -> Iterator[list[dict[str, JsonValue]]]:
        """The spans recorded on this thread until the block ends, in finish order."""
        batch: list[dict[str, JsonValue]] = []
        previous = getattr(self._local, "batch", None)
        self._local.batch = batch
        try:
            yield batch
        finally:
            self._local.batch = previous

    def _emit(self, record: dict[str, JsonValue]) -> None:
        batch = getattr(self._local, "batch", None)
        if batch is not None:
            batch.append(record)
        if self._sink is not None:
            self._sink(record)
