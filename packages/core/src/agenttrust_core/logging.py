"""Logging helpers for AgentTrust.

As a library, AgentTrust never configures the root logger: it only attaches a
``NullHandler`` to its own ``agenttrust`` logger. Applications (such as the CLI)
decide handlers and formatting, and attach a ``RedactionFilter`` to each handler so no
secret value reaches a log.
"""

from __future__ import annotations

import logging

from agenttrust_core.redaction import LayeredRedactor, Redactor

__all__ = ["ROOT_LOGGER_NAME", "RedactionFilter", "get_logger"]

ROOT_LOGGER_NAME = "agenttrust"

logging.getLogger(ROOT_LOGGER_NAME).addHandler(logging.NullHandler())


def get_logger(name: str) -> logging.Logger:
    """Return the logger ``agenttrust.<name>`` (or ``agenttrust`` for an empty name)."""
    name = name.strip(".")
    if not name or name == ROOT_LOGGER_NAME:
        return logging.getLogger(ROOT_LOGGER_NAME)
    if name.startswith(ROOT_LOGGER_NAME + "."):
        return logging.getLogger(name)
    return logging.getLogger(f"{ROOT_LOGGER_NAME}.{name}")


class RedactionFilter(logging.Filter):
    """Handler filter that removes secrets from the message, traceback and stack.

    The message is formatted with its arguments first, so a secret passed as an
    argument (``log.info("token %s", token)``) is redacted too. A ``LayeredRedactor``
    also removes known key formats and authentication headers. Entropy stays off:
    a log line mixes identifiers with the message, and those identifiers look random.
    """

    def __init__(self, redactor: Redactor | LayeredRedactor) -> None:
        super().__init__()
        self.redactor = redactor

    def filter(self, record: logging.LogRecord) -> bool:
        # An empty exact-value redactor has nothing to do. A layered one always does:
        # the detectors are on even when the project loaded no secrets.
        if isinstance(self.redactor, Redactor) and not self.redactor:
            return True
        try:
            message = self.redactor.redact(record.getMessage())
            exc_text = record.exc_text
            if record.exc_info and not exc_text:
                exc_text = logging.Formatter().formatException(record.exc_info)
            if exc_text:
                exc_text = self.redactor.redact(exc_text)
            stack = self.redactor.redact(record.stack_info) if record.stack_info else None
        except Exception:
            # The record may contain the secret that made redaction fail. Drop it.
            message, exc_text, stack = "log redaction failed", None, None
        record.msg = message
        record.args = None
        record.exc_text = exc_text
        record.stack_info = stack
        return True
