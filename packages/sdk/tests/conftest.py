"""Every test starts with no registered tools and outside the runner process."""

from __future__ import annotations

import threading

import pytest

from agenttrust import context, decorators


@pytest.fixture(autouse=True)
def _isolated_process_state(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(decorators, "_REGISTRY", {})
    monkeypatch.setattr(context, "_RUNNER_PROCESS", threading.Event())
