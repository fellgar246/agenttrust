"""Logging helpers for AgentTrust.

As a library, AgentTrust never configures the root logger: it only attaches a
``NullHandler`` to its own ``agenttrust`` logger. Applications (such as the CLI)
decide handlers and formatting, and attach a ``RedactionFilter`` to each handler so no
secret value reaches a log.
"""

from __future__ import annotations

import logging

from agenttrust_core.redaction import Redactor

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
    """Handler filter that removes secret values from the message, traceback and stack.

    The message is formatted with its arguments first, so a secret passed as an
    argument (``log.info("token %s", token)``) is redacted too.
    """

    def __init__(self, redactor: Redactor) -> None:
        super().__init__()
        self.redactor = redactor

    def filter(self, record: logging.LogRecord) -> bool:
        if not self.redactor:
            return True
        record.msg = self.redactor.redact(record.getMessage())
        record.args = None
        if record.exc_info and not record.exc_text:
            record.exc_text = logging.Formatter().formatException(record.exc_info)
        if record.exc_text:
            record.exc_text = self.redactor.redact(record.exc_text)
        if record.stack_info:
            record.stack_info = self.redactor.redact(record.stack_info)
        return True
