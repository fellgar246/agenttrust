"""Recognize secret values by their format.

Two levels:

- ``find_known_secret``: well-known credential formats (``sk-…``, ``AKIA…``, ``ghp_…``).
  Precise enough to warn about a literal value in the configuration (``CFG-W04``).
- ``looks_like_secret``: those formats, or a long random-looking token. Used to treat a
  variable as secret even when its name does not say so (``${DB_URL}``); a false
  positive only hides a value, it never leaks one.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Final, NamedTuple

__all__ = ["KNOWN_SECRET_FORMATS", "KnownSecret", "find_known_secret", "looks_like_secret"]

KNOWN_SECRET_FORMATS: Final[tuple[tuple[str, re.Pattern[str]], ...]] = tuple(
    (kind, re.compile(pattern))
    for kind, pattern in (
        ("Anthropic API key", r"\bsk-ant-[A-Za-z0-9_-]{20,}"),
        ("OpenAI API key", r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}"),
        ("AWS access key id", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        ("GitHub token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})"),
        ("Slack token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
        ("Google API key", r"\bAIza[0-9A-Za-z_-]{35}"),
        ("Stripe secret key", r"\b[rs]k_live_[0-9A-Za-z]{24,}"),
        ("Hugging Face token", r"\bhf_[A-Za-z0-9]{30,}"),
        ("private key", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    )
)
"""``(description, pattern)`` of credential formats with a recognizable prefix."""

_TOKEN: Final = re.compile(r"^[A-Za-z0-9+/=_-]{24,}$")
_MIN_ENTROPY_BITS: Final = 4.0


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


def _entropy_bits(value: str) -> float:
    counts = Counter(value)
    return -sum(n / len(value) * math.log2(n / len(value)) for n in counts.values())


def _looks_random(value: str) -> bool:
    """A long token of mixed letters and digits with high per-character entropy."""
    if not _TOKEN.match(value):
        return False
    classes = sum(
        any(test(char) for char in value) for test in (str.islower, str.isupper, str.isdigit)
    )
    return classes >= 3 and _entropy_bits(value) >= _MIN_ENTROPY_BITS


def looks_like_secret(value: str) -> bool:
    """Whether ``value`` should be handled as a secret because of its format."""
    return find_known_secret(value) is not None or _looks_random(value)
