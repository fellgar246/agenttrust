"""``LocalFSObjectStore``: the shared contract plus filesystem-specific guarantees."""

from __future__ import annotations

import io
import os
import stat
import threading
from datetime import UTC
from pathlib import Path

import pytest

from agenttrust_core.errors import (
    InvalidObjectKeyError,
    ObjectExistsError,
    ObjectNotFoundError,
    ProviderError,
)
from agenttrust_core.providers import ObjectStore
from agenttrust_core.providers.local import LocalFSObjectStore, object_store
from agenttrust_core.testing.contracts import ObjectStoreContract


class TestLocalFSObjectStoreContract(ObjectStoreContract):
    @pytest.fixture
    def store(self, tmp_path: Path) -> ObjectStore:
        return LocalFSObjectStore(tmp_path / ".agenttrust")


@pytest.fixture
def store(tmp_path: Path) -> LocalFSObjectStore:
    return LocalFSObjectStore(tmp_path / ".agenttrust")


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


# ---------------------------------------------------------------- layout on disk


def test_opening_a_store_creates_nothing(tmp_path: Path) -> None:
    store = LocalFSObjectStore(tmp_path / ".agenttrust")
    assert not store.exists("a")
    assert list(store.list()) == []
    with pytest.raises(ObjectNotFoundError):
        store.get("a")
    store.delete("a")
    assert not (tmp_path / ".agenttrust").exists()


def test_keys_map_to_relative_paths(store: LocalFSObjectStore) -> None:
    store.put("runs/run_1/manifest.json", b"{}")
    assert (store.root / "runs" / "run_1" / "manifest.json").read_bytes() == b"{}"


def test_files_are_0600_and_directories_0700(store: LocalFSObjectStore) -> None:
    old_umask = os.umask(0o022)
    try:
        store.put("runs/run_1/trials/t1.json", b"{}")
        store.put("runs/run_1/trials/t1.json", b"{}")  # a replacement keeps the mode
        store.put("runs/run_1/trials/t2.json", b"{}", if_absent=True)
    finally:
        os.umask(old_umask)
    assert _mode(store.root) == 0o700
    for directory in ["runs", "runs/run_1", "runs/run_1/trials", "tmp"]:
        assert _mode(store.root / directory) == 0o700, directory
    for name in ["t1.json", "t2.json"]:
        assert _mode(store.root / "runs" / "run_1" / "trials" / name) == 0o600


def test_uri_is_an_absolute_file_uri(store: LocalFSObjectStore) -> None:
    uri = store.uri("runs/run_1/manifest.json")
    assert uri == (store.root / "runs" / "run_1" / "manifest.json").as_uri()
    assert uri.startswith("file:///")


def test_root_is_resolved(tmp_path: Path) -> None:
    (tmp_path / "real").mkdir()
    (tmp_path / "link").symlink_to(tmp_path / "real")
    store = LocalFSObjectStore(tmp_path / "link" / ".." / "real")
    assert store.root == (tmp_path / "real").resolve()
    assert repr(store) == f"LocalFSObjectStore({str(store.root)!r})"


def test_modified_at_is_utc(store: LocalFSObjectStore) -> None:
    info = store.put("a", b"x")
    assert info.modified_at.tzinfo is UTC
    (listed,) = store.list()
    assert listed.modified_at == info.modified_at
    assert listed.sha256 is None  # listings do not read the content


# ---------------------------------------------------------------- symbolic links


@pytest.fixture
def outside(tmp_path: Path) -> Path:
    target = tmp_path / "outside"
    target.mkdir()
    (target / "secret.txt").write_bytes(b"outside the store")
    return target


def test_symlinked_directory_in_the_path_is_rejected(
    store: LocalFSObjectStore, outside: Path
) -> None:
    store.put("runs/placeholder", b"x")
    (store.root / "runs" / "escape").symlink_to(outside)
    key = "runs/escape/secret.txt"
    for operation in (store.get, store.open, store.exists, store.delete):
        with pytest.raises(InvalidObjectKeyError, match="symbolic link"):
            operation(key)
    with pytest.raises(InvalidObjectKeyError, match="symbolic link"):
        store.put(key, b"overwrite")
    with pytest.raises(InvalidObjectKeyError, match="symbolic link"):
        list(store.list("runs/escape/"))
    assert (outside / "secret.txt").read_bytes() == b"outside the store"


def test_symlinked_file_is_rejected(store: LocalFSObjectStore, outside: Path) -> None:
    store.put("placeholder", b"x")
    (store.root / "link.txt").symlink_to(outside / "secret.txt")
    for operation in (store.get, store.open, store.exists, store.delete):
        with pytest.raises(InvalidObjectKeyError, match="symbolic link"):
            operation("link.txt")
    with pytest.raises(InvalidObjectKeyError, match="symbolic link"):
        store.put("link.txt", b"overwrite")
    assert (outside / "secret.txt").read_bytes() == b"outside the store"
    assert (store.root / "link.txt").is_symlink()


def test_symlink_swapped_in_after_the_check_is_not_followed(
    store: LocalFSObjectStore, outside: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store.put("a.txt", b"inside")
    real_stat = os.stat

    def swap_then_stat(name: str, *args: object, **kwargs: object) -> os.stat_result:
        result = real_stat(name, *args, **kwargs)  # type: ignore[arg-type]
        if name == "a.txt" and not (store.root / "a.txt").is_symlink():
            (store.root / "a.txt").unlink()
            (store.root / "a.txt").symlink_to(outside / "secret.txt")
        return result

    monkeypatch.setattr(os, "stat", swap_then_stat)
    with pytest.raises(InvalidObjectKeyError, match="symbolic link"):
        store.get("a.txt")


def test_listing_skips_symbolic_links(store: LocalFSObjectStore, outside: Path) -> None:
    store.put("runs/run_1/manifest.json", b"{}")
    (store.root / "runs" / "linked_dir").symlink_to(outside)
    (store.root / "runs" / "linked_file.json").symlink_to(outside / "secret.txt")
    assert [info.key for info in store.list()] == ["runs/run_1/manifest.json"]


# ---------------------------------------------------------------- reserved and foreign names


def test_temp_dir_is_reserved(store: LocalFSObjectStore) -> None:
    store.put("a", b"x")
    for key in ["tmp", "tmp/put-0001"]:
        with pytest.raises(InvalidObjectKeyError, match="reserved"):
            store.put(key, b"x")
        with pytest.raises(InvalidObjectKeyError, match="reserved"):
            store.get(key)
    assert [info.key for info in store.list()] == ["a"]
    assert list((store.root / "tmp").iterdir()) == []  # no temporary file left behind


def test_custom_temp_dir(tmp_path: Path) -> None:
    store = LocalFSObjectStore(tmp_path, temp_dir="scratch")
    store.put("tmp/allowed", b"x")
    assert (tmp_path / "scratch").is_dir()
    with pytest.raises(InvalidObjectKeyError):
        store.put("scratch/x", b"x")


@pytest.mark.parametrize("temp_dir", ["", "a/b", "..", "with space"])
def test_temp_dir_must_be_one_valid_segment(tmp_path: Path, temp_dir: str) -> None:
    with pytest.raises(InvalidObjectKeyError):
        LocalFSObjectStore(tmp_path, temp_dir=temp_dir)


def test_listing_skips_names_that_are_not_valid_keys(store: LocalFSObjectStore) -> None:
    store.put("runs/ok.json", b"{}")
    (store.root / "runs" / "has space.json").write_bytes(b"{}")
    (store.root / "runs" / "bad dir").mkdir()
    (store.root / "runs" / "bad dir" / "x.json").write_bytes(b"{}")
    (store.root / "runs" / "fifo").mkdir()
    os.mkfifo(store.root / "runs" / "fifo" / "pipe")
    assert [info.key for info in store.list()] == ["runs/ok.json"]


def test_special_files_are_not_objects(store: LocalFSObjectStore) -> None:
    store.put("placeholder", b"x")
    os.mkfifo(store.root / "pipe")
    assert not store.exists("pipe")
    with pytest.raises(ObjectNotFoundError):
        store.get("pipe")
    store.delete("pipe")  # not an object: nothing to delete
    assert (store.root / "pipe").exists()


# ---------------------------------------------------------------- conflicts between keys


def test_key_below_an_existing_object_is_rejected(store: LocalFSObjectStore) -> None:
    store.put("runs", b"a file")
    with pytest.raises(InvalidObjectKeyError, match="parent path is an existing object"):
        store.put("runs/run_1/manifest.json", b"{}")
    assert not store.exists("runs/run_1/manifest.json")
    with pytest.raises(ObjectNotFoundError):
        store.get("runs/run_1/manifest.json")
    store.delete("runs/run_1/manifest.json")
    assert [info.key for info in store.list("runs/")] == []


def test_key_that_is_a_prefix_of_other_objects_is_rejected(store: LocalFSObjectStore) -> None:
    store.put("runs/run_1/manifest.json", b"{}")
    with pytest.raises(InvalidObjectKeyError, match="prefix of other objects"):
        store.put("runs/run_1", b"x")
    store.delete("runs/run_1")
    assert store.exists("runs/run_1/manifest.json")


# ---------------------------------------------------------------- atomicity


class _FailingStream(io.RawIOBase):
    def __init__(self) -> None:
        self.calls = 0

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        self.calls += 1
        if self.calls > 1:
            raise OSError("connection reset")
        return b"partial"


def test_failed_write_keeps_the_previous_object(store: LocalFSObjectStore) -> None:
    store.put("manifest.json", b"previous")
    with pytest.raises(OSError, match="connection reset"):
        store.put("manifest.json", _FailingStream())  # type: ignore[arg-type]
    assert store.get("manifest.json") == b"previous"
    assert list((store.root / "tmp").iterdir()) == []


def test_concurrent_if_absent_writes_have_one_winner(store: LocalFSObjectStore) -> None:
    store.put("placeholder", b"x")
    results: list[str] = []
    barrier = threading.Barrier(8)

    def write(n: int) -> None:
        barrier.wait()
        try:
            store.put("trials/t1.json", f"writer {n}".encode(), if_absent=True)
            results.append(f"won {n}")
        except ObjectExistsError:
            results.append("lost")

    threads = [threading.Thread(target=write, args=(n,)) for n in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    winners = [r for r in results if r.startswith("won")]
    assert len(winners) == 1
    assert results.count("lost") == 7
    assert store.get("trials/t1.json") == f"writer {winners[0].split()[1]}".encode()


def test_directory_removed_while_writing(
    store: LocalFSObjectStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(LocalFSObjectStore, "_open_dir", lambda *args, **kwargs: None)
    with pytest.raises(ProviderError, match="could not create the directory"):
        store.put("a/b", b"x")


def test_other_os_errors_propagate(
    store: LocalFSObjectStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    store.put("a/b", b"x")
    real_open = os.open

    def denied(path: object, flags: int, *args: object, **kwargs: object) -> int:
        if path == "a":
            raise PermissionError(13, "Permission denied")
        return real_open(path, flags, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "open", denied)
    with pytest.raises(PermissionError):
        store.get("a/b")


@pytest.fixture
def file_stat(tmp_path: Path) -> os.stat_result:
    regular = tmp_path / "regular"
    regular.write_bytes(b"")
    return regular.stat()


def test_file_removed_after_the_check(
    store: LocalFSObjectStore, monkeypatch: pytest.MonkeyPatch, file_stat: os.stat_result
) -> None:
    store.put("placeholder", b"x")
    monkeypatch.setattr(object_store, "_lstat", lambda name, dir_fd: file_stat)
    with pytest.raises(ObjectNotFoundError):
        store.get("gone.json")


def test_fifo_swapped_in_after_the_check_does_not_block(
    store: LocalFSObjectStore, monkeypatch: pytest.MonkeyPatch, file_stat: os.stat_result
) -> None:
    store.put("placeholder", b"x")
    os.mkfifo(store.root / "pipe")
    monkeypatch.setattr(object_store, "_lstat", lambda name, dir_fd: file_stat)
    with pytest.raises(ObjectNotFoundError):
        store.get("pipe")


def test_unreadable_object_propagates_the_os_error(
    store: LocalFSObjectStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    store.put("a/b", b"x")
    real_open = os.open

    def denied(path: object, flags: int, *args: object, **kwargs: object) -> int:
        if path == "b":
            raise PermissionError(13, "Permission denied")
        return real_open(path, flags, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "open", denied)
    with pytest.raises(PermissionError):
        store.get("a/b")
