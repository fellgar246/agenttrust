"""Exact-value redaction of secrets in text and bytes.

A ``Redactor`` knows secret values (usually ``LoadedProject.secrets.values()``) and
replaces every occurrence of them, also in the encodings a secret commonly takes when it
travels inside other data: JSON string escaping (also twice, for JSON stored inside a
JSON string such as tool arguments in a span), URL encoding and base64 (standard and
URL-safe, at any alignment inside a longer encoded text).

The default placeholder is ``[REDACTED:secret]``, so a reader can tell an exact value
from a header or an entropy redaction.
"""

from __future__ import annotations

import base64
import json
import re
import threading
from collections.abc import Iterable
from typing import Final
from urllib.parse import quote, quote_plus

from agenttrust_core.redaction.detectors import REDACTED_SECRET

__all__ = ["MIN_REDACTED_LENGTH", "REDACTED", "Redactor", "encoded_forms"]

REDACTED: Final = REDACTED_SECRET
MIN_REDACTED_LENGTH: Final = 4
"""Shorter values are not redacted: replacing them everywhere would garble the text."""

# For a value placed after 0, 1 or 2 other bytes, the base64 characters that depend only
# on the value start this far into the encoding of (padding + value).
_BASE64_SKIP: Final = {0: 0, 1: 2, 2: 3}


def _base64_forms(data: bytes) -> set[str]:
    forms: set[str] = set()
    for offset, skip in _BASE64_SKIP.items():
        encoded = base64.b64encode(b"\0" * offset + data).decode("ascii")
        total = offset + len(data)
        end = 4 * (total // 3) + total % 3  # drop characters that mix in following bytes
        needle = encoded[skip:end]
        if len(needle) >= MIN_REDACTED_LENGTH:
            forms.add(needle)
            forms.add(needle.translate(str.maketrans("+/", "-_")))
    return forms


def encoded_forms(value: str) -> set[str]:
    """``value`` and the encodings of it that ``Redactor`` looks for."""
    escaped = json.dumps(value)[1:-1]
    forms = {
        value,
        escaped,
        json.dumps(escaped)[1:-1],
        json.dumps(value, ensure_ascii=False)[1:-1],
        quote(value, safe=""),
        quote_plus(value, safe=""),
    }
    forms |= _base64_forms(value.encode("utf-8"))
    return {form for form in forms if len(form) >= MIN_REDACTED_LENGTH}


class Redactor:
    """Replaces known secret values with ``placeholder``; safe to share between threads.

    ``repr`` and ``len`` report how many values it knows, never the values. The default
    placeholder is ``[REDACTED:secret]``.
    """

    def __init__(self, values: Iterable[str] = (), *, placeholder: str = REDACTED) -> None:
        self._placeholder = placeholder
        self._lock = threading.Lock()
        self._values: set[str] = set()
        self._forms: tuple[str, ...] = ()
        self._text: re.Pattern[str] | None = None
        self._bytes: re.Pattern[bytes] | None = None
        self.add(*values)

    def add(self, *values: str) -> None:
        """Start redacting ``values``; empty and very short values are ignored."""
        new = {value for value in values if len(value) >= MIN_REDACTED_LENGTH} - self._values
        if not new:
            return
        with self._lock:
            self._values |= new
            forms = set().union(*(encoded_forms(value) for value in self._values))
            self._forms = tuple(sorted(forms, key=lambda form: (-len(form), form)))
            self._text = re.compile("|".join(re.escape(form) for form in self._forms))
            self._bytes = re.compile(
                b"|".join(re.escape(form.encode("utf-8")) for form in self._forms)
            )

    def redact(self, text: str) -> str:
        pattern = self._text
        return text if pattern is None else pattern.sub(self._placeholder, text)

    def find(self, text: str) -> tuple[tuple[int, int], ...]:
        """``(start, end)`` of each known value in ``text``, also in its encoded forms."""
        pattern = self._text
        if pattern is None:
            return ()
        return tuple(match.span() for match in pattern.finditer(text))

    def redact_bytes(self, data: bytes) -> bytes:
        pattern = self._bytes
        if pattern is None:
            return data
        return pattern.sub(self._placeholder.encode("utf-8"), data)

    def __len__(self) -> int:
        return len(self._values)

    def __bool__(self) -> bool:
        return bool(self._values)

    def __repr__(self) -> str:
        return f"Redactor(values={len(self._values)})"
