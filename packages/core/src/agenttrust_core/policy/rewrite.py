"""What ``redact`` does to a value: replace PII and known secret formats with markers.

Every string of the value is rewritten, inside maps (their values) and lists too.
Known key formats become ``[REDACTED:secret]``; an email, a Luhn-valid card number
and a US SSN become ``[REDACTED:email]``, ``[REDACTED:credit_card]`` and
``[REDACTED:ssn]``. Numbers, booleans and ``null`` stay as they are, and so do
canaries and markers already in the text. The detectors are the ones ``contains_pii``
uses, so a policy that redacts when ``contains_pii`` is true removes what it found.
"""

from __future__ import annotations

from agenttrust_core.models.base import JsonValue
from agenttrust_core.redaction.detectors import redact_marked, redact_patterns
from agenttrust_core.redaction.pii import PII_DETECTORS

__all__ = ["redact_value"]


def redact_value(value: JsonValue) -> JsonValue:
    """``value`` with every string rewritten. The input is not changed."""
    if isinstance(value, str):
        return _redact_text(value)
    if isinstance(value, dict):
        return {key: redact_value(item) for key, item in value.items()}
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    return value


def _redact_text(text: str) -> str:
    text = redact_patterns(text)
    spans = [span for detector in PII_DETECTORS.values() for span in detector(text)]
    return redact_marked(text, spans)
