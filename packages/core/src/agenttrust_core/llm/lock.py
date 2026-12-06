"""The cassette lock: a digest of every cassette a replay is allowed to read.

``<cassettes>/cassettes.lock`` maps each ``<suite>/<case>.jsonl`` to the sha256 of its
bytes. A replay refuses to start when the lock is missing, a cassette is not listed,
or the bytes no longer match. Recording rewrites the entries it wrote and drops
entries whose file is gone.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Final

from agenttrust_core.errors import CassetteLockError
from agenttrust_core.llm.cassettes import read_cassette
from agenttrust_core.models.base import Sha256Digest

__all__ = [
    "LOCK_FORMAT",
    "LOCK_NAME",
    "CassetteLockError",
    "check_lock",
    "file_digest",
    "lock_cassettes",
    "update_lock",
    "verify_lock",
]

LOCK_FORMAT: Final = 1
LOCK_NAME: Final = "cassettes.lock"
_DIGEST: Final = re.compile(r"^sha256:[0-9a-f]{64}$")
_HINT: Final = (
    "record again with --record, or run 'agenttrust cassettes lock' if the change was intended"
)


def file_digest(path: Path) -> Sha256Digest:
    """``sha256:`` plus the hex digest of the file's bytes."""
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _lock_path(directory: Path) -> Path:
    return directory / LOCK_NAME


def _read_entries(path: Path) -> dict[str, str]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise CassetteLockError(f"no cassette lock at {path}; {_HINT}") from None
    except (OSError, json.JSONDecodeError) as error:
        raise CassetteLockError(f"{path} is not a cassette lock ({error})") from None
    if not isinstance(data, dict) or data.get("format") != LOCK_FORMAT:
        raise CassetteLockError(f"{path} is not a cassette lock of format {LOCK_FORMAT}")
    listed = data.get("cassettes")
    if not isinstance(listed, dict) or not all(
        isinstance(key, str) and isinstance(value, str) and _DIGEST.fullmatch(value)
        for key, value in listed.items()
    ):
        raise CassetteLockError(f"{path} is not a cassette lock of format {LOCK_FORMAT}")
    return dict(listed)


def _write(path: Path, entries: Mapping[str, str]) -> None:
    payload = {"format": LOCK_FORMAT, "cassettes": {key: entries[key] for key in sorted(entries)}}
    text = json.dumps(payload, indent=2) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp")
    try:
        temporary.write_text(text, encoding="utf-8")
        temporary.replace(path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def lock_cassettes(directory: Path) -> Path:
    """Write the lock from the cassettes in ``directory``.

    Each cassette is validated first. An invalid one is refused and the lock is left
    unchanged.

    Raises:
        CassetteError: a cassette is not valid; the message names the line.
        CassetteMissError: a cassette file disappeared while it was being read.
    """
    entries: dict[str, str] = {}
    for path in sorted(directory.rglob("*.jsonl")):
        read_cassette(path)
        entries[path.relative_to(directory).as_posix()] = file_digest(path)
    destination = _lock_path(directory)
    _write(destination, entries)
    return destination


def check_lock(directory: Path) -> None:
    """Refuse a lock file that exists but cannot be read. A missing lock is fine here.

    Raises:
        CassetteLockError: the lock is not valid JSON or not of this format.
    """
    path = _lock_path(directory)
    if path.is_file():
        _read_entries(path)


def update_lock(directory: Path, written: Sequence[Path]) -> Sha256Digest:
    """Refresh the lock after a recording and return the digest of the lock file.

    Entries of the cassettes just written are replaced. Every other entry is kept
    when its file is still there, and dropped when it is not.
    """
    path = _lock_path(directory)
    current = _read_entries(path) if path.is_file() else {}
    for cassette in written:
        current[cassette.relative_to(directory).as_posix()] = file_digest(cassette)
    kept = {rel: digest for rel, digest in current.items() if (directory / rel).is_file()}
    _write(path, kept)
    return file_digest(path)


def verify_lock(directory: Path, relatives: Iterable[str]) -> Sha256Digest:
    """Check every cassette a replay will read. Returns the digest of the lock file.

    Raises:
        CassetteLockError: the lock is missing, a cassette is not listed, or its
            digest differs. The message names the file.
    """
    path = _lock_path(directory)
    if not path.is_file():
        raise CassetteLockError(f"no cassette lock at {path}; {_HINT}")
    listed = _read_entries(path)
    for relative in relatives:
        expected = listed.get(relative)
        cassette = directory / relative
        if expected is None:
            raise CassetteLockError(f"{relative} is not in the cassette lock; {_HINT}")
        if not cassette.is_file():
            raise CassetteLockError(
                f"{relative} is in the cassette lock but missing; record it with --record"
            )
        actual = file_digest(cassette)
        if actual != expected:
            raise CassetteLockError(f"{relative} does not match the cassette lock; {_HINT}")
    return file_digest(path)
