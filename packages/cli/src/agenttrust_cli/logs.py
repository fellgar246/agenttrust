"""Logging for the CLI: warnings to stderr, with every known secret redacted."""

from __future__ import annotations

import logging
import sys
from typing import Final, TextIO

from agenttrust_core.logging import ROOT_LOGGER_NAME, RedactionFilter
from agenttrust_core.redaction import Redactor

__all__ = ["configure_logging", "redactor"]

_FORMAT: Final = "%(levelname)s %(name)s: %(message)s"

redactor = Redactor()
"""Shared by every handler the CLI installs; commands add the secrets they load."""


class _StderrHandler(logging.StreamHandler[TextIO]):
    """Writes to the current ``sys.stderr``, which tests may replace."""

    def __init__(self) -> None:
        super().__init__()
        self.setFormatter(logging.Formatter(_FORMAT))
        self.addFilter(RedactionFilter(redactor))

    def emit(self, record: logging.LogRecord) -> None:
        self.stream = sys.stderr
        super().emit(record)


def configure_logging(level: int = logging.WARNING) -> None:
    """Send AgentTrust log records to stderr. Calling it again changes only the level."""
    logger = logging.getLogger(ROOT_LOGGER_NAME)
    if not any(isinstance(handler, _StderrHandler) for handler in logger.handlers):
        logger.addHandler(_StderrHandler())
    logger.setLevel(level)
