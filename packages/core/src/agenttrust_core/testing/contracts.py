"""Reusable contract tests for infrastructure implementations.

A package that implements an interface (for example an S3 ``ObjectStore``) proves it
behaves like the local one by subclassing the contract in a pytest module::

    import pytest
    from agenttrust_core.testing.contracts import ObjectStoreContract

    class TestS3ObjectStore(ObjectStoreContract):
        @pytest.fixture
        def store(self, bucket: str) -> ObjectStore:
            return S3ObjectStore(bucket, prefix=f"test-{uuid4()}/")

The ``store`` fixture must return an empty store. Every ``test_*`` method of the
contract then runs against it.
"""

from __future__ import annotations

import hashlib
import io

import pytest

from agenttrust_core.errors import InvalidObjectKeyError, ObjectExistsError, ObjectNotFoundError
from agenttrust_core.providers.base import (
    MAX_OBJECT_KEY_LENGTH,
    MAX_OBJECT_KEY_SEGMENT_LENGTH,
    ObjectStore,
)

__all__ = ["INVALID_OBJECT_KEYS", "ObjectStoreContract"]

INVALID_OBJECT_KEYS: tuple[str, ...] = (
    "",
    "/absolute",
    "a/../b",
    "..",
    ".",
    "./a",
    "a/.",
    "a//b",
    "trailing/",
    "nul\x00byte",
    "with space",
    "back\\slash",
    "accented-\u00e9",
    "colon:name",
    "x" * (MAX_OBJECT_KEY_SEGMENT_LENGTH + 1),
    "/".join(["x" * 200] * 6),
)
"""Keys every ``ObjectStore`` must reject with ``InvalidObjectKeyError``."""


def _sha256(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


class ObjectStoreContract:
    """Behavior every ``ObjectStore`` implementation must have."""

    @pytest.fixture
    def store(self) -> ObjectStore:
        """Return an empty store; implementations override this fixture."""
        raise NotImplementedError("override the 'store' fixture to return an empty store")

    # ------------------------------------------------------------------ basics

    def test_implements_the_protocol(self, store: ObjectStore) -> None:
        assert isinstance(store, ObjectStore)

    def test_put_then_get_returns_the_same_bytes(self, store: ObjectStore) -> None:
        data = bytes(range(256)) * 4
        info = store.put("runs/run_1/trials/t1.json", data)
        assert store.get("runs/run_1/trials/t1.json") == data
        assert info.key == "runs/run_1/trials/t1.json"
        assert info.size == len(data)
        assert info.sha256 in {None, _sha256(data)}

    def test_put_reports_content_type_and_metadata(self, store: ObjectStore) -> None:
        info = store.put(
            "report.json", b"{}", content_type="application/json", metadata={"run": "r1"}
        )
        assert info.content_type == "application/json"
        assert dict(info.metadata) == {"run": "r1"}
        assert info.modified_at.utcoffset() is not None

    def test_put_accepts_a_binary_stream(self, store: ObjectStore) -> None:
        data = b"line\n" * 300_000  # larger than one read chunk
        info = store.put("traces/big.jsonl", io.BytesIO(data))
        assert info.size == len(data)
        assert store.get("traces/big.jsonl") == data

    def test_empty_object(self, store: ObjectStore) -> None:
        assert store.put("empty", b"").size == 0
        assert store.get("empty") == b""
        assert store.exists("empty")

    def test_put_replaces_an_existing_object(self, store: ObjectStore) -> None:
        store.put("manifest.json", b"old content")
        store.put("manifest.json", b"new")
        assert store.get("manifest.json") == b"new"

    def test_open_streams_the_content(self, store: ObjectStore) -> None:
        store.put("a/b.txt", b"streamed")
        with store.open("a/b.txt") as stream:
            assert stream.read() == b"streamed"

    # ------------------------------------------------------------------ if_absent

    def test_put_if_absent_creates_a_new_object(self, store: ObjectStore) -> None:
        store.put("trials/t1.json", b"first", if_absent=True)
        assert store.get("trials/t1.json") == b"first"

    def test_put_if_absent_on_an_existing_key_fails(self, store: ObjectStore) -> None:
        store.put("trials/t1.json", b"first")
        with pytest.raises(ObjectExistsError):
            store.put("trials/t1.json", b"second", if_absent=True)
        assert store.get("trials/t1.json") == b"first"

    # ------------------------------------------------------------------ missing objects

    def test_get_missing_object(self, store: ObjectStore) -> None:
        with pytest.raises(ObjectNotFoundError):
            store.get("missing.json")

    def test_open_missing_object(self, store: ObjectStore) -> None:
        with pytest.raises(ObjectNotFoundError):
            store.open("missing.json")

    def test_a_prefix_is_not_an_object(self, store: ObjectStore) -> None:
        store.put("runs/run_1/manifest.json", b"{}")
        assert not store.exists("runs/run_1")
        with pytest.raises(ObjectNotFoundError):
            store.get("runs/run_1")

    def test_exists(self, store: ObjectStore) -> None:
        assert not store.exists("k")
        store.put("k", b"v")
        assert store.exists("k")

    def test_delete_is_idempotent(self, store: ObjectStore) -> None:
        store.put("k", b"v")
        store.delete("k")
        assert not store.exists("k")
        store.delete("k")
        store.delete("never/stored")

    # ------------------------------------------------------------------ listing

    def test_list_is_sorted_by_key(self, store: ObjectStore) -> None:
        # No two keys differ only in case: they may collide on case-insensitive filesystems.
        keys = ["b", "a/z", "a/b/c", "a-b", "a.b", "Z", "a/b/a", "_x", "0"]
        for key in keys:
            store.put(key, key.encode())
        listed = [info.key for info in store.list()]
        assert listed == sorted(keys)
        assert {info.key: info.size for info in store.list()} == {k: len(k) for k in keys}

    def test_list_filters_by_string_prefix(self, store: ObjectStore) -> None:
        for key in ["runs/run_1/a", "runs/run_10/a", "runs/run_2/a", "tags/latest.json"]:
            store.put(key, b"x")
        assert [i.key for i in store.list("runs/")] == [
            "runs/run_1/a",
            "runs/run_10/a",
            "runs/run_2/a",
        ]
        assert [i.key for i in store.list("runs/run_1")] == ["runs/run_1/a", "runs/run_10/a"]
        assert [i.key for i in store.list("runs/run_1/")] == ["runs/run_1/a"]
        assert [i.key for i in store.list("tags/latest.json")] == ["tags/latest.json"]
        assert list(store.list("nothing/")) == []

    def test_list_of_an_empty_store(self, store: ObjectStore) -> None:
        assert list(store.list()) == []

    def test_deleted_objects_are_not_listed(self, store: ObjectStore) -> None:
        store.put("a/1", b"x")
        store.put("a/2", b"x")
        store.delete("a/1")
        assert [i.key for i in store.list("a/")] == ["a/2"]

    # ------------------------------------------------------------------ keys and uris

    @pytest.mark.parametrize("key", INVALID_OBJECT_KEYS)
    def test_invalid_keys_are_rejected(self, store: ObjectStore, key: str) -> None:
        with pytest.raises(InvalidObjectKeyError):
            store.put(key, b"x")
        with pytest.raises(InvalidObjectKeyError):
            store.get(key)
        with pytest.raises(InvalidObjectKeyError):
            store.open(key)
        with pytest.raises(InvalidObjectKeyError):
            store.exists(key)
        with pytest.raises(InvalidObjectKeyError):
            store.delete(key)
        with pytest.raises(InvalidObjectKeyError):
            store.uri(key)

    def test_longest_valid_key(self, store: ObjectStore) -> None:
        key = "/".join(["k" * 200] * 5)
        key += "k" * (MAX_OBJECT_KEY_LENGTH - len(key))
        assert len(key) == MAX_OBJECT_KEY_LENGTH
        store.put(key, b"x")
        assert store.get(key) == b"x"
        assert [info.key for info in store.list()] == [key]

    def test_longest_valid_segment(self, store: ObjectStore) -> None:
        key = "a/" + "k" * MAX_OBJECT_KEY_SEGMENT_LENGTH
        store.put(key, b"x")
        assert store.get(key) == b"x"

    @pytest.mark.parametrize("prefix", ["/abs", "a/../", "a//", "nul\x00"])
    def test_invalid_list_prefix_is_rejected(self, store: ObjectStore, prefix: str) -> None:
        with pytest.raises(InvalidObjectKeyError):
            list(store.list(prefix))

    def test_uri_is_absolute_and_stable(self, store: ObjectStore) -> None:
        uri = store.uri("runs/run_1/manifest.json")
        assert "://" in uri
        assert uri.endswith("runs/run_1/manifest.json")
        assert store.uri("runs/run_1/manifest.json") == uri
