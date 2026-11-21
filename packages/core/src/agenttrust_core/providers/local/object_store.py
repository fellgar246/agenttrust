"""``ObjectStore`` on a local directory."""

from __future__ import annotations

import errno
import hashlib
import os
import posixpath
import secrets
import stat
from collections.abc import Callable, Iterator, Mapping
from contextlib import ExitStack, suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import BinaryIO

from agenttrust_core.errors import (
    InvalidObjectKeyError,
    ObjectExistsError,
    ObjectNotFoundError,
    ProviderError,
)
from agenttrust_core.providers.base import ObjectInfo, validate_object_key

__all__ = ["LocalFSObjectStore"]

_CHUNK_BYTES = 1024 * 1024
_DIR_MODE = 0o700
_FILE_MODE = 0o600
_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | _CLOEXEC
# O_NONBLOCK: a FIFO swapped in after the type check must not block the open.
_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | _CLOEXEC
_CREATE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | _CLOEXEC
_NOT_A_DIRECTORY = {errno.ENOTDIR, errno.ELOOP}


def _modified_at(st: os.stat_result) -> datetime:
    return datetime.fromtimestamp(st.st_mtime, UTC)


def _lstat(name: str, dir_fd: int) -> os.stat_result | None:
    try:
        return os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None


def _unlink_quietly(name: str, dir_fd: int) -> None:
    with suppress(FileNotFoundError):
        os.unlink(name, dir_fd=dir_fd)


def _is_valid_key(key: str) -> bool:
    try:
        validate_object_key(key)
    except InvalidObjectKeyError:
        return False
    return True


def _is_kind(name: str, dir_fd: int, kind: Callable[[int], bool]) -> bool:
    st = _lstat(name, dir_fd)
    return st is not None and kind(st.st_mode)


def _may_contain(directory: str, prefix: str) -> bool:
    """Whether keys under ``directory`` (ending in '/') can start with ``prefix``."""
    return directory.startswith(prefix) or prefix.startswith(directory)


def _write_all(fd: int, data: bytes | BinaryIO) -> tuple[int, str]:
    digest = hashlib.sha256()
    size = 0
    with os.fdopen(fd, "wb", closefd=False) as file:
        if isinstance(data, bytes | bytearray | memoryview):
            chunks: Iterator[bytes] = iter((bytes(data),))
        else:
            chunks = iter(lambda: data.read(_CHUNK_BYTES), b"")
        for chunk in chunks:
            file.write(chunk)
            digest.update(chunk)
            size += len(chunk)
    os.fsync(fd)
    return size, "sha256:" + digest.hexdigest()


class LocalFSObjectStore:
    """Objects stored as files under ``root``; the key is the relative path.

    - Writes go to a temporary file in ``root/<temp_dir>`` (same filesystem), are synced
      to disk and then renamed into place, so readers never see a partial object.
    - ``put(if_absent=True)`` hard-links the finished temporary file to the key, which
      fails atomically when the key exists: two concurrent writers cannot both win.
    - Files are created with mode 0600 and directories with 0700.
    - Paths are walked one segment at a time through directory descriptors that never
      follow symbolic links, so a symbolic link anywhere below ``root`` on a key's path
      raises ``InvalidObjectKeyError``, even if it appears after a previous check.
      Listings skip symbolic links. Long keys work even where the OS limits full paths
      to 1024 bytes (macOS).
    - Keys under ``temp_dir`` are reserved for the store itself.

    Directories are created on the first write, so opening a store has no side effects.
    The store tolerates crashes of the process; durability against power loss depends
    on the filesystem. POSIX only.
    """

    def __init__(self, root: Path | str, *, temp_dir: str = "tmp") -> None:
        if "/" in validate_object_key(temp_dir):
            raise InvalidObjectKeyError("temp_dir must be a single path segment")
        self._root = Path(os.path.realpath(root))
        self._temp_dir = temp_dir

    @property
    def root(self) -> Path:
        """Absolute directory that holds the objects."""
        return self._root

    def __repr__(self) -> str:
        return f"LocalFSObjectStore({str(self._root)!r})"

    # ------------------------------------------------------------------ paths

    def _segments(self, key: str) -> list[str]:
        segments = validate_object_key(key).split("/")
        if segments[0] == self._temp_dir:
            raise InvalidObjectKeyError(
                f"invalid object key {key[:120]!r}: '{self._temp_dir}/' is reserved by the store"
            )
        return segments

    @staticmethod
    def _symlink_error(key: str) -> InvalidObjectKeyError:
        return InvalidObjectKeyError(
            f"invalid object key {key[:120]!r}: its path contains a symbolic link"
        )

    def _open_dir(self, segments: list[str], key: str, *, create: bool) -> int | None:
        """Open ``root/<segments>`` without following links; ``None`` if it is missing."""
        if create:
            self._root.mkdir(mode=_DIR_MODE, parents=True, exist_ok=True)
        try:
            fd = os.open(self._root, _DIR_FLAGS)
        except FileNotFoundError:
            return None
        for segment in segments:
            try:
                if create:
                    with suppress(FileExistsError):
                        os.mkdir(segment, _DIR_MODE, dir_fd=fd)
                child = os.open(segment, _DIR_FLAGS, dir_fd=fd)
            except FileNotFoundError:
                os.close(fd)
                return None
            except OSError as error:
                st = _lstat(segment, fd)
                os.close(fd)
                if error.errno not in _NOT_A_DIRECTORY or st is None:
                    raise
                if stat.S_ISLNK(st.st_mode):
                    raise self._symlink_error(key) from None
                if create:
                    raise InvalidObjectKeyError(
                        f"invalid object key {key[:120]!r}: a parent path is an existing object"
                    ) from None
                return None
            os.close(fd)
            fd = child
        return fd

    def _make_dir(self, segments: list[str], key: str) -> int:
        fd = self._open_dir(segments, key, create=True)
        if fd is None:  # removed by another process while being created
            raise ProviderError(f"could not create the directory for {key!r} under {self._root}")
        return fd

    def _leaf(self, name: str, dir_fd: int, key: str) -> os.stat_result | None:
        st = _lstat(name, dir_fd)
        if st is not None and stat.S_ISLNK(st.st_mode):
            raise self._symlink_error(key)
        return st

    def _open_file(self, key: str) -> int:
        *parents, name = self._segments(key)
        dir_fd = self._open_dir(parents, key, create=False)
        if dir_fd is None:
            raise ObjectNotFoundError(f"no object stored under {key!r}")
        try:
            st = self._leaf(name, dir_fd, key)
            if st is None or not stat.S_ISREG(st.st_mode):
                raise ObjectNotFoundError(f"no object stored under {key!r}")
            try:
                fd = os.open(name, _READ_FLAGS, dir_fd=dir_fd)
            except FileNotFoundError:
                raise ObjectNotFoundError(f"no object stored under {key!r}") from None
            except OSError as error:
                if error.errno in _NOT_A_DIRECTORY:
                    raise self._symlink_error(key) from None
                raise
        finally:
            os.close(dir_fd)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            raise ObjectNotFoundError(f"no object stored under {key!r}")
        return fd

    # ------------------------------------------------------------------ ObjectStore

    def put(
        self,
        key: str,
        data: bytes | BinaryIO,
        *,
        content_type: str | None = None,
        metadata: Mapping[str, str] | None = None,
        if_absent: bool = False,
    ) -> ObjectInfo:
        *parents, name = self._segments(key)
        with ExitStack() as cleanup:
            dir_fd = self._make_dir(parents, key)
            cleanup.callback(os.close, dir_fd)
            st = self._leaf(name, dir_fd, key)
            if st is not None and stat.S_ISDIR(st.st_mode):
                raise InvalidObjectKeyError(
                    f"invalid object key {key[:120]!r}: it is a prefix of other objects"
                )
            temp_fd = self._make_dir([self._temp_dir], self._temp_dir)
            cleanup.callback(os.close, temp_fd)
            temp_name = f"put-{secrets.token_hex(8)}"
            fd = os.open(temp_name, _CREATE_FLAGS, _FILE_MODE, dir_fd=temp_fd)
            cleanup.callback(_unlink_quietly, temp_name, temp_fd)
            try:
                size, sha256 = _write_all(fd, data)
            finally:
                os.close(fd)
            if if_absent:
                try:
                    os.link(temp_name, name, src_dir_fd=temp_fd, dst_dir_fd=dir_fd)
                except FileExistsError:
                    raise ObjectExistsError(f"an object is already stored under {key!r}") from None
            else:
                os.replace(temp_name, name, src_dir_fd=temp_fd, dst_dir_fd=dir_fd)
            os.fsync(dir_fd)
            written = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        return ObjectInfo(
            key=key,
            size=size,
            sha256=sha256,
            content_type=content_type,
            modified_at=_modified_at(written),
            metadata=dict(metadata or {}),
        )

    def get(self, key: str) -> bytes:
        with os.fdopen(self._open_file(key), "rb") as file:
            return file.read()

    def open(self, key: str) -> BinaryIO:
        return os.fdopen(self._open_file(key), "rb")

    def exists(self, key: str) -> bool:
        *parents, name = self._segments(key)
        dir_fd = self._open_dir(parents, key, create=False)
        if dir_fd is None:
            return False
        try:
            st = self._leaf(name, dir_fd, key)
        finally:
            os.close(dir_fd)
        return st is not None and stat.S_ISREG(st.st_mode)

    def delete(self, key: str) -> None:
        *parents, name = self._segments(key)
        dir_fd = self._open_dir(parents, key, create=False)
        if dir_fd is None:
            return
        try:
            st = self._leaf(name, dir_fd, key)
            if st is not None and stat.S_ISREG(st.st_mode):
                with suppress(FileNotFoundError):
                    os.unlink(name, dir_fd=dir_fd)
        finally:
            os.close(dir_fd)

    def list(self, prefix: str = "") -> Iterator[ObjectInfo]:
        if prefix.removesuffix("/"):
            validate_object_key(prefix.removesuffix("/"))
        directory = prefix.rpartition("/")[0]
        segments = self._segments(directory) if directory else []
        start_fd = self._open_dir(segments, prefix, create=False)
        if start_fd is None:
            return
        found: dict[str, ObjectInfo] = {}
        try:
            for current, dirnames, filenames, dir_fd in os.fwalk(
                ".", dir_fd=start_fd, follow_symlinks=False
            ):
                relative = posixpath.normpath(posixpath.join(directory, current))
                base = "" if relative == "." else relative + "/"
                dirnames[:] = [
                    name
                    for name in dirnames
                    if not (base == "" and name == self._temp_dir)
                    and _may_contain(base + name + "/", prefix)
                    and _is_valid_key(base + name)
                    and _is_kind(name, dir_fd, stat.S_ISDIR)
                ]
                for name in filenames:
                    key = base + name
                    if not key.startswith(prefix) or not _is_valid_key(key):
                        continue
                    st = _lstat(name, dir_fd)
                    if st is not None and stat.S_ISREG(st.st_mode):
                        found[key] = ObjectInfo(
                            key=key, size=st.st_size, modified_at=_modified_at(st)
                        )
        finally:
            os.close(start_fd)
        for key in sorted(found):
            yield found[key]

    def uri(self, key: str) -> str:
        return self._root.joinpath(*self._segments(key)).as_uri()
