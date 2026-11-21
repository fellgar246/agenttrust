"""Infrastructure protocols, their models and the portable object key rule."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta, timezone

import pytest
from pydantic import SecretStr, ValidationError

from agenttrust_core.errors import InvalidObjectKeyError
from agenttrust_core.providers import (
    MAX_OBJECT_KEY_LENGTH,
    JobQueue,
    Lease,
    ObjectInfo,
    ObjectStore,
    SecretStore,
    TraceEnvelope,
    TraceSource,
    validate_object_key,
)
from agenttrust_core.testing.contracts import INVALID_OBJECT_KEYS

NOW = datetime(2026, 11, 21, 12, 0, tzinfo=timezone(timedelta(hours=-6)))


@pytest.mark.parametrize(
    "key",
    ["a", "runs/run_01J/manifest.json", "A-Z_0.9", ".hidden", "a/..b/c..", "x" * 255],
)
def test_valid_object_keys(key: str) -> None:
    assert validate_object_key(key) == key


@pytest.mark.parametrize("key", INVALID_OBJECT_KEYS)
def test_invalid_object_keys(key: str) -> None:
    with pytest.raises(InvalidObjectKeyError):
        validate_object_key(key)


@pytest.mark.parametrize(
    ("key", "reason"),
    [
        ("", "must not be empty"),
        ("x" * (MAX_OBJECT_KEY_LENGTH + 1), "at most 1024 characters"),
        ("a\x00", "NUL"),
        ("/a", "leading '/'"),
        ("a//b", "empty segments"),
        ("a/..", "'..' segments"),
        ("a/b c", "letters, digits"),
        ("a/" + "x" * 256, "at most 255 characters"),
    ],
)
def test_invalid_key_message_names_the_rule(key: str, reason: str) -> None:
    with pytest.raises(InvalidObjectKeyError, match=reason) as caught:
        validate_object_key(key)
    assert caught.value.code == "provider.invalid_object_key"
    assert len(str(caught.value)) < 300  # long keys are truncated in the message


def test_object_info_normalizes_to_utc_and_is_immutable() -> None:
    info = ObjectInfo(key="a", size=3, modified_at=NOW)
    assert info.modified_at.tzinfo is UTC
    assert info.sha256 is None
    assert info.content_type is None
    assert info.metadata == {}
    with pytest.raises(ValidationError):
        ObjectInfo(key="a", size=-1, modified_at=NOW)
    with pytest.raises(ValidationError):
        ObjectInfo(key="a", size=1, modified_at=NOW, sha256="md5:abc")
    with pytest.raises(ValidationError):
        ObjectInfo(key="a", size=1, modified_at=NOW.replace(tzinfo=None))
    with pytest.raises(ValidationError):
        info.size = 4  # type: ignore[misc]


def test_lease_and_trace_envelope() -> None:
    lease = Lease(
        job_id="j1",
        queue="trials",
        payload={"case": "c1"},
        attempt=1,
        expires_at=NOW,
        token="opaque",  # noqa: S106 - a lease token, not a password
    )
    assert lease.expires_at.tzinfo is UTC
    with pytest.raises(ValidationError):
        Lease.model_validate(lease.model_dump() | {"attempt": 0})
    envelope = TraceEnvelope(
        source_id="prod", trace_id="abc", received_at=NOW, spans=({"name": "root"},)
    )
    assert envelope.model_dump(mode="json")["received_at"] == "2026-11-21T18:00:00Z"


# ---------------------------------------------------------------- structural typing


class _Queue:
    def enqueue(
        self, queue: str, payload: object, *, job_id: str | None = None, delay_s: float = 0
    ) -> str:
        return job_id or "generated"

    def reserve(
        self, queue: str, *, visibility_timeout_s: float = 300, wait_s: float = 0
    ) -> Lease | None:
        return None

    def ack(self, lease: Lease) -> None:
        return None

    def nack(self, lease: Lease, *, requeue: bool = True, delay_s: float = 0) -> None:
        return None

    def extend(self, lease: Lease, seconds: float) -> Lease:
        return lease


class _Secrets:
    def get(self, name: str) -> SecretStr:
        return SecretStr("value")

    def has(self, name: str) -> bool:
        return True


class _Traces:
    @property
    def id(self) -> str:
        return "prod"

    def iter_traces(
        self,
        *,
        since: datetime | None = None,
        until: datetime | None = None,
        limit: int | None = None,
    ) -> Iterator[TraceEnvelope]:
        yield TraceEnvelope(source_id=self.id, trace_id="t", received_at=NOW, spans=())


def test_protocols_are_structural() -> None:
    queue: JobQueue = _Queue()
    secrets: SecretStore = _Secrets()
    traces: TraceSource = _Traces()
    assert isinstance(queue, JobQueue)
    assert isinstance(secrets, SecretStore)
    assert isinstance(traces, TraceSource)
    assert [t.source_id for t in traces.iter_traces()] == ["prod"]
    assert not isinstance(_Secrets(), ObjectStore)
    assert not isinstance(object(), JobQueue)
