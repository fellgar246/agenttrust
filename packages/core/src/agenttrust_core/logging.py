"""Logging helpers for AgentTrust.

As a library, AgentTrust never configures the root logger: it only attaches a
``NullHandler`` to its own ``agenttrust`` logger. Applications (such as the CLI)
decide handlers and formatting.
"""

from __future__ import annotations

import logging

__all__ = ["ROOT_LOGGER_NAME", "get_logger"]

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
