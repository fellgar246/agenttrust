"""Cloud-agnostic infrastructure interfaces.

The core talks to storage, queues, secrets and trace sources only through these
protocols. Local implementations live in ``agenttrust_core.providers.local``; cloud
implementations ship as separate packages, so the core never imports a cloud SDK.

The interfaces are synchronous; async callers wrap them with ``asyncio.to_thread``.
Reusable contract tests for implementations live in ``agenttrust_core.testing.contracts``.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from typing import BinaryIO, Protocol, runtime_checkable

from pydantic import Field, JsonValue, SecretStr

from agenttrust_core.errors import InvalidObjectKeyError
from agenttrust_core.models.base import ATModel, Sha256Digest, UtcDatetime

__all__ = [
    "MAX_OBJECT_KEY_LENGTH",
    "MAX_OBJECT_KEY_SEGMENT_LENGTH",
    "JobQueue",
    "Lease",
    "ObjectInfo",
    "ObjectStore",
    "SecretStore",
    "TraceEnvelope",
    "TraceSource",
    "validate_object_key",
]

MAX_OBJECT_KEY_LENGTH = 1024
"""Longest object key, in characters, that every backend must accept."""

MAX_OBJECT_KEY_SEGMENT_LENGTH = 255
"""Longest segment between two ``/``: the file name limit of common filesystems."""

_SEGMENT_RE = re.compile(r"[A-Za-z0-9._-]+")


def _key_problem(key: str) -> str | None:
    if not key:
        return "must not be empty"
    if len(key) > MAX_OBJECT_KEY_LENGTH:
        return f"must be at most {MAX_OBJECT_KEY_LENGTH} characters"
    if "\x00" in key:
        return "must not contain NUL bytes"
    if key.startswith("/"):
        return "must be relative (no leading '/')"
    for segment in key.split("/"):
        if not segment:
            return "must not contain empty segments ('//' or a trailing '/')"
        if len(segment) > MAX_OBJECT_KEY_SEGMENT_LENGTH:
            return f"segments must be at most {MAX_OBJECT_KEY_SEGMENT_LENGTH} characters"
        if segment in {".", ".."}:
            return "must not contain '.' or '..' segments"
        if not _SEGMENT_RE.fullmatch(segment):
            return "segments may only contain letters, digits, '.', '_' and '-'"
    return None


def validate_object_key(key: str) -> str:
    """Return ``key`` unchanged if it is portable to every backend, else raise.

    A valid key is one or more segments of ``[A-Za-z0-9._-]`` separated by ``/``,
    with no ``.`` or ``..`` segment, no leading ``/``, no NUL byte, at most
    ``MAX_OBJECT_KEY_SEGMENT_LENGTH`` characters per segment and at most
    ``MAX_OBJECT_KEY_LENGTH`` characters in total. Every ``ObjectStore`` applies this rule, so
    a key that works locally also works on a remote store.

    Keys that differ only in letter case may name the same object on case-insensitive
    filesystems (the macOS and Windows defaults), so callers must not rely on case alone
    to tell two keys apart.

    Raises:
        InvalidObjectKeyError: if the key breaks any of the rules above.
    """
    problem = _key_problem(key)
    if problem is not None:
        raise InvalidObjectKeyError(f"invalid object key {key[:120]!r}: {problem}")
    return key


# --------------------------------------------------------------------------- object store


class ObjectInfo(ATModel):
    """Description of one stored object."""

    key: str
    """Object key, as passed to ``put``."""
    size: int = Field(ge=0)
    """Size in bytes."""
    sha256: Sha256Digest | None = None
    """Content digest; ``None`` when the backend does not know it without reading."""
    content_type: str | None = None
    """MIME type given to ``put``; listings may leave it out."""
    modified_at: UtcDatetime
    """Last write time."""
    metadata: Mapping[str, str] = Field(default_factory=dict)
    """User metadata given to ``put``; listings may leave it out."""


@runtime_checkable
class ObjectStore(Protocol):
    """Flat key → bytes storage (a local directory, S3, GCS…).

    Keys follow ``validate_object_key``; every method raises ``InvalidObjectKeyError``
    for an invalid key. Writes are atomic: a reader sees the old object or the new one,
    never a partial write.
    """

    def put(
        self,
        key: str,
        data: bytes | BinaryIO,
        *,
        content_type: str | None = None,
        metadata: Mapping[str, str] | None = None,
        if_absent: bool = False,
    ) -> ObjectInfo:
        """Store ``data`` under ``key``, replacing any existing object.

        With ``if_absent=True`` the write fails with ``ObjectExistsError`` when the key
        already holds an object, and the stored object is left untouched.
        """
        ...

    def get(self, key: str) -> bytes:
        """Return the object's content; ``ObjectNotFoundError`` if there is none."""
        ...

    def open(self, key: str) -> BinaryIO:
        """Open the object for streaming reads; ``ObjectNotFoundError`` if missing.

        The caller closes the returned stream.
        """
        ...

    def exists(self, key: str) -> bool:
        """Whether an object is stored under ``key``."""
        ...

    def delete(self, key: str) -> None:
        """Remove the object; deleting a missing key is not an error."""
        ...

    def list(self, prefix: str = "") -> Iterator[ObjectInfo]:
        """Yield the objects whose key starts with ``prefix``, sorted by key.

        ``prefix`` is a plain string prefix (``runs/run_1`` matches ``runs/run_10/x``).
        Listed entries may leave ``sha256``, ``content_type`` and ``metadata`` empty.
        """
        ...

    def uri(self, key: str) -> str:
        """Absolute URI of the object (``file:///…``, ``s3://…``), for display and links."""
        ...


# --------------------------------------------------------------------------- job queue


class Lease(ATModel):
    """A reserved job: it must be acknowledged before ``expires_at``."""

    job_id: str
    queue: str
    payload: JsonValue
    attempt: int = Field(ge=1)
    """1 on the first delivery; grows each time an expired lease returns to the queue."""
    expires_at: UtcDatetime
    token: str
    """Opaque proof of reservation; a stale token cannot ack or extend the job."""


@runtime_checkable
class JobQueue(Protocol):
    """Work queue with at-least-once delivery.

    A lease that expires without ``ack`` goes back to the queue with ``attempt + 1``,
    so handlers must be idempotent.
    """

    def enqueue(
        self,
        queue: str,
        payload: JsonValue,
        *,
        job_id: str | None = None,
        delay_s: float = 0,
    ) -> str:
        """Add a job and return its id. Enqueuing an existing ``job_id`` is a no-op."""
        ...

    def reserve(
        self,
        queue: str,
        *,
        visibility_timeout_s: float = 300,
        wait_s: float = 0,
    ) -> Lease | None:
        """Lease the next ready job, waiting up to ``wait_s``; ``None`` if there is none."""
        ...

    def ack(self, lease: Lease) -> None:
        """Mark the job done; ``LeaseExpiredError`` if the lease is no longer held."""
        ...

    def nack(self, lease: Lease, *, requeue: bool = True, delay_s: float = 0) -> None:
        """Release the job: back to the queue after ``delay_s``, or dropped."""
        ...

    def extend(self, lease: Lease, seconds: float) -> Lease:
        """Push the lease's expiry ``seconds`` past now and return the renewed lease."""
        ...


# --------------------------------------------------------------------------- secrets


@runtime_checkable
class SecretStore(Protocol):
    """Read-only access to secrets by name.

    There is deliberately no way to list values. Errors name the secret, never a value.
    """

    def get(self, name: str) -> SecretStr:
        """Return the secret; ``SecretNotFoundError`` if it is not defined."""
        ...

    def has(self, name: str) -> bool:
        """Whether the secret is defined."""
        ...


# --------------------------------------------------------------------------- traces


class TraceEnvelope(ATModel):
    """One trace read from a trace source, before interpretation.

    The spans are raw. ``trajectory_from_envelope`` redacts them before a
    trajectory is built, which is what an offline policy or evaluator reads.
    """

    source_id: str
    trace_id: str
    received_at: UtcDatetime
    spans: tuple[JsonValue, ...]
    """Spans in OpenTelemetry JSON form; untrusted until they have been redacted."""


@runtime_checkable
class TraceSource(Protocol):
    """A source of production traces (JSONL files, an OTLP collector…)."""

    @property
    def id(self) -> str:
        """Stable identifier of the source, copied into every envelope."""
        ...

    def iter_traces(
        self,
        *,
        since: UtcDatetime | None = None,
        until: UtcDatetime | None = None,
        limit: int | None = None,
    ) -> Iterator[TraceEnvelope]:
        """Yield traces received in ``[since, until)``, at most ``limit`` of them."""
        ...
