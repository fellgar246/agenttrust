"""Logging for the CLI: warnings to stderr, with every known secret redacted."""

from __future__ import annotations

import io
import logging
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Final, TextIO

from agenttrust_core.logging import ROOT_LOGGER_NAME, RedactionFilter
from agenttrust_core.redaction import LayeredRedactor, Redactor

__all__ = ["capture_log", "configure_logging", "redactor"]

_FORMAT: Final = "%(levelname)s %(name)s: %(message)s"
_FILE_FORMAT: Final = "%(asctime)s %(levelname)s %(name)s: %(message)s"

redactor = LayeredRedactor(Redactor())
"""Shared by every handler the CLI installs; commands add the secrets they load.

Known key formats and authentication headers are removed even before a project is
loaded. Entropy is not: log lines mix run and trial ids with the message.
"""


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
    """Send AgentTrust log records of ``level`` and above to stderr.

    Calling it again changes only the level.
    """
    logger = logging.getLogger(ROOT_LOGGER_NAME)
    handler = next((h for h in logger.handlers if isinstance(h, _StderrHandler)), None)
    if handler is None:
        handler = _StderrHandler()
        logger.addHandler(handler)
    handler.setLevel(level)
    logger.setLevel(level)


@contextmanager
def capture_log(level: int = logging.INFO) -> Iterator[io.StringIO]:
    """Collect AgentTrust log records of ``level`` and above, redacted, while active.

    The stderr handler keeps its own level, so the terminal does not get noisier.
    """
    logger = logging.getLogger(ROOT_LOGGER_NAME)
    buffer = io.StringIO()
    handler = logging.StreamHandler(buffer)
    handler.setLevel(level)
    handler.setFormatter(logging.Formatter(_FILE_FORMAT))
    handler.addFilter(RedactionFilter(redactor))
    previous = logger.level
    logger.addHandler(handler)
    if previous == logging.NOTSET or previous > level:
        logger.setLevel(level)
    try:
        yield buffer
    finally:
        logger.removeHandler(handler)
        logger.setLevel(previous)
