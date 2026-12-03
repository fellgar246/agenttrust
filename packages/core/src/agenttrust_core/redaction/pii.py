"""Optional payload detectors: an email address and a Luhn-valid card number.

Both are off unless the project lists them. They run only on payload strings, after
the known formats, so a card number that is also a loaded secret stays
``[REDACTED:secret]``.
"""

from __future__ import annotations

import re
from typing import Final

from agenttrust_core.redaction.detectors import marker_for

__all__ = ["credit_card_spans", "email_spans", "luhn_ok"]

_EMAIL: Final = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9-])"
)
# 13 to 19 digits, with a space or hyphen between them. A longer run of digits is not a card.
_CARD: Final = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")


def luhn_ok(digits: str) -> bool:
    """The Luhn checksum used by payment card numbers."""
    total = 0
    for index, char in enumerate(reversed(digits)):
        value = int(char)
        if index % 2 == 1:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def email_spans(text: str) -> tuple[tuple[int, int, str], ...]:
    """Email addresses as ``(start, end, marker)``."""
    marker = marker_for("email")
    return tuple((match.start(), match.end(), marker) for match in _EMAIL.finditer(text))


def credit_card_spans(text: str) -> tuple[tuple[int, int, str], ...]:
    """Card numbers of 13 to 19 digits that pass Luhn. Separators may be spaces or hyphens."""
    marker = marker_for("credit_card")
    found: list[tuple[int, int, str]] = []
    for match in _CARD.finditer(text):
        digits = "".join(char for char in match.group() if char.isdigit())
        if 13 <= len(digits) <= 19 and luhn_ok(digits):
            found.append((match.start(), match.end(), marker))
    return tuple(found)
