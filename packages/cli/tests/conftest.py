"""Shared setup for the CLI tests."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _plain_typer_output(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep Typer's help and usage errors free of terminal styles.

    Typer decides at import time to force a terminal when ``GITHUB_ACTIONS``,
    ``FORCE_COLOR`` or ``PY_COLORS`` is set, and then splits option names with color
    codes. The tests read that output as text.
    """
    monkeypatch.setattr("typer.rich_utils.FORCE_TERMINAL", None)


@pytest.fixture(autouse=True)
def _no_host_signing_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """Start CLI tests without any signing key from the invoking shell."""
    monkeypatch.delenv("AGENTTRUST_SIGNING_KEY", raising=False)
