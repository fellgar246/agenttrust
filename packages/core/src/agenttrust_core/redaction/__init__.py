"""Redaction of secrets before anything is stored.

``Redactor`` replaces secret values the project loaded. The detectors replace secrets
the platform was not given: known key formats, authentication headers and high-entropy
tokens. Callers import either from this package; ``redaction.py`` is now this package.
"""

from agenttrust_core.redaction.detectors import (
    REDACTED_ENTROPY,
    REDACTED_HEADER,
    REDACTED_SECRET,
    redact_entropy,
    redact_header_text,
    redact_json_headers,
    redact_patterns,
)
from agenttrust_core.redaction.layered import LayeredRedactor
from agenttrust_core.redaction.project import redactor_for
from agenttrust_core.redaction.spans import redact_trace
from agenttrust_core.redaction.values import MIN_REDACTED_LENGTH, REDACTED, Redactor, encoded_forms

__all__ = [
    "MIN_REDACTED_LENGTH",
    "REDACTED",
    "REDACTED_ENTROPY",
    "REDACTED_HEADER",
    "REDACTED_SECRET",
    "LayeredRedactor",
    "Redactor",
    "encoded_forms",
    "redact_entropy",
    "redact_header_text",
    "redact_json_headers",
    "redact_patterns",
    "redact_trace",
    "redactor_for",
]
