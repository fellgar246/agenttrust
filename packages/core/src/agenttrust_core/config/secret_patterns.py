"""Recognize secret values by their format.

Two levels:

- ``find_known_secret``: well-known credential formats (``sk-…``, ``AKIA…``, ``ghp_…``).
  Precise enough to warn about a literal value in the configuration (``CFG-W04``).
- ``looks_like_secret``: those formats, or a long random-looking token. Used to treat a
  variable as secret even when its name does not say so (``${DB_URL}``); a false
  positive only hides a value, it never leaks one.

The formats themselves live in ``redaction.detectors`` and are reexported here, so
``CFG-W04`` keeps warning about the same values.
"""

from __future__ import annotations

from typing import NamedTuple

from agenttrust_core.redaction.detectors import KNOWN_SECRET_FORMATS, looks_random

__all__ = ["KNOWN_SECRET_FORMATS", "KnownSecret", "find_known_secret", "looks_like_secret"]


class KnownSecret(NamedTuple):
    kind: str
    """What it looks like, e.g. ``"OpenAI API key"``."""
    text: str
    """The matching part of the value."""


def find_known_secret(value: str) -> KnownSecret | None:
    """The first well-known credential found in ``value``, if any."""
    for kind, pattern in KNOWN_SECRET_FORMATS:
        if match := pattern.search(value):
            return KnownSecret(kind, match.group())
    return None


def looks_like_secret(value: str) -> bool:
    """Whether ``value`` should be handled as a secret because of its format."""
    return find_known_secret(value) is not None or looks_random(value)
