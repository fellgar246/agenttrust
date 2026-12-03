"""Find possible secrets in files that are about to leave the machine.

The result names the file, line, column and kind. It never includes the secret.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from agenttrust_core.errors import SecretFoundError
from agenttrust_core.redaction.detectors import find_secrets
from agenttrust_core.redaction.layered import RedactionRules
from agenttrust_core.redaction.pii import credit_card_spans, email_spans

__all__ = ["SecretHit", "find_in_text", "require_no_secrets", "scan_path"]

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


def find_in_text(
    text: str, rules: RedactionRules | None = None
) -> tuple[tuple[int, int, str], ...]:
    """Possible secrets in ``text``.

    Without ``rules`` this is :func:`find_secrets`. With a project's rules, entropy
    follows ``rules.entropy``, and project patterns, opted-in PII and detectors are
    reported under their own names. A built-in hit wins when two overlap.
    """
    found = [
        hit for hit in find_secrets(text) if rules is None or rules.entropy or hit[2] != "entropy"
    ]
    if rules is None:
        return tuple(found)
    extra: list[tuple[int, int, str]] = []
    for name, pattern in rules.patterns:
        extra.extend((match.start(), match.end(), name) for match in pattern.finditer(text))
    if "email" in rules.pii:
        extra.extend((start, end, "email") for start, end, _marker in email_spans(text))
    if "credit_card" in rules.pii:
        extra.extend((start, end, "credit_card") for start, end, _marker in credit_card_spans(text))
    for detector in rules.detectors:
        extra.extend((start, end, detector.name) for start, end in detector.find(text))
    taken = [(start, end) for start, end, _kind in found]
    for start, end, kind in sorted(extra, key=lambda item: (item[0], -(item[1] - item[0]))):
        if end <= start or any(start < right and end > left for left, right in taken):
            continue
        found.append((start, end, kind))
        taken.append((start, end))
    found.sort(key=lambda item: item[0])
    return tuple(found)


def scan_path(path: Path, rules: RedactionRules | None = None) -> tuple[SecretHit, ...]:
    """Hits under ``path``. A directory reports paths relative to itself."""
    hits: list[SecretHit] = []
    for file in _files(path):
        text = _readable(file)
        if text is None:
            continue
        shown = file.name if path.is_file() else file.relative_to(path).as_posix()
        hits.extend(
            SecretHit(shown, *_position(text, start), kind)
            for start, _end, kind in find_in_text(text, rules)
        )
    return tuple(hits)


def require_no_secrets(path: Path, rules: RedactionRules | None = None) -> None:
    """Refuse to publish ``path`` when it contains a possible secret.

    Raises:
        SecretFoundError: at least one hit. The message is the first file and position.
    """
    hits = scan_path(path, rules)
    if hits:
        raise SecretFoundError(tuple((hit.path, hit.line, hit.column, hit.kind) for hit in hits))
