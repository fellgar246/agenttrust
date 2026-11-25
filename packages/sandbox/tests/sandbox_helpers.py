"""Shared helpers for the sandbox tests: fake runner commands, setups and invocations."""

from __future__ import annotations

import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from agenttrust_core.models.config import AgentConfig, CaseInput, NetworkConfig, SandboxLimits
from agenttrust_core.models.enums import SandboxProfile, ToolMode
from agenttrust_core.models.execution import AgentInvocation, TrialSetup
from agenttrust_core.models.ids import new_id

FAKE_RUNNER = Path(__file__).resolve().parent / "runners" / "fake_runner.py"
FAKE_DOCKER = Path(__file__).resolve().parent / "runners" / "fake_docker.py"
AGENT = AgentConfig.model_validate(
    {
        "name": "support",
        "entrypoint": "app.main:run",
        "model": {"provider": "openai", "name": "small-model"},
        "tools": [{"name": "lookup_order", "risk": "low"}],
    }
)


def runner(behavior: str) -> tuple[str, ...]:
    """The command of the fake runner with ``behavior`` (``-I``: no user site, no env)."""
    return (sys.executable, "-I", str(FAKE_RUNNER), behavior)


def make_setup(project_root: Path, **fields: Any) -> TrialSetup:
    data: dict[str, Any] = {
        "run_id": new_id("run"),
        "trial_id": new_id("trl"),
        "seed": 7,
        "profile": SandboxProfile.NONE,
        "network": NetworkConfig(),
        "limits": SandboxLimits(timeout_s=10),
        "project_root": project_root,
        "unsafe_local": True,
        **fields,
    }
    return TrialSetup(**data)


def make_invocation(
    setup: TrialSetup,
    *,
    mocks: Mapping[str, list[dict[str, Any]]] | None = None,
    tool_mode: ToolMode = ToolMode.MOCK,
) -> AgentInvocation:
    return AgentInvocation.model_validate(
        {
            "run_id": setup.run_id,
            "trial_id": setup.trial_id,
            "seed": setup.seed,
            "agent": AGENT.model_dump(mode="json"),
            "input": CaseInput.model_validate(
                {"messages": [{"role": "user", "content": "hi"}]}
            ).model_dump(mode="json"),
            "tool_mode": tool_mode,
            "mocks": mocks or {},
        }
    )


def fake_docker(directory: Path) -> Path:
    """An executable ``docker`` in ``directory`` that runs the fake docker script."""
    path = directory / "docker"
    path.write_text(
        f'#!/bin/sh\nexec "{sys.executable}" -I "{FAKE_DOCKER}" "$@"\n', encoding="utf-8"
    )
    path.chmod(0o755)
    return path
