"""Find possible secrets in files that are about to leave the machine.

The result names the file, line, column and kind. It never includes the secret.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from agenttrust_core.errors import SecretFoundError
from agenttrust_core.redaction.detectors import find_secrets

__all__ = ["SecretHit", "require_no_secrets", "scan_path"]

_SKIP_DIRS = frozenset({".git", "__pycache__"})


@dataclass(frozen=True, slots=True)
class SecretHit:
    """Where a possible secret starts. The secret itself is not stored."""

    path: str
    line: int
    column: int
    kind: str


def _position(text: str, offset: int) -> tuple[int, int]:
    line = text.count("\n", 0, offset) + 1
    last = text.rfind("\n", 0, offset)
    return line, offset - last


def _readable(path: Path) -> str | None:
    data = path.read_bytes()
    if b"\0" in data[:8192]:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _files(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    found: list[Path] = []
    for item in sorted(path.rglob("*")):
        if not item.is_file():
            continue
        if any(part in _SKIP_DIRS for part in item.relative_to(path).parts):
            continue
        found.append(item)
    return found


def scan_path(path: Path) -> tuple[SecretHit, ...]:
    """Hits under ``path``. A directory reports paths relative to itself."""
    hits: list[SecretHit] = []
    for file in _files(path):
        text = _readable(file)
        if text is None:
            continue
        shown = file.name if path.is_file() else file.relative_to(path).as_posix()
        hits.extend(
            SecretHit(shown, *_position(text, start), kind)
            for start, _end, kind in find_secrets(text)
        )
    return tuple(hits)


def require_no_secrets(path: Path) -> None:
    """Refuse to publish ``path`` when it contains a possible secret.

    Raises:
        SecretFoundError: at least one hit. The message is the first file and position.
    """
    hits = scan_path(path)
    if hits:
        raise SecretFoundError(tuple((hit.path, hit.line, hit.column, hit.kind) for hit in hits))
