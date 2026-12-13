"""Helpers for the tests of ``agenttrust run`` and ``agenttrust report``.

The commands run the quickstart project with the fake sandbox backend in place of the
real components, which are not installed in the test environment.
"""

from __future__ import annotations

import dataclasses
import json
import re
import shutil
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner, Result

from agenttrust_cli.main import app
from agenttrust_core.harness import HarnessComponents
from agenttrust_core.harness.environment import CI_PROVIDERS
from agenttrust_core.models.execution import AgentInvocation
from agenttrust_core.testing.fakes import (
    FakeEvaluator,
    FakeSandboxBackend,
    NoPolicies,
    ScriptedAgent,
    ToolCall,
)

REPO = Path(__file__).resolve().parents[3]
QUICKSTART = REPO / "examples" / "quickstart"
GOOD = ScriptedAgent(
    tool_calls=(ToolCall("lookup_order", {"order_id": "1001"}),),
    answer="Done (reference R-1001).",
    data={"intent": "status", "order_id": "1001"},
)
"""Meets every expectation the quickstart's checks evaluate, in every case."""
UNKNOWN_ORDER = "1099"
"""The order of the quickstart case whose lookup fails."""
_ORDER = re.compile(r"order (\d+)")
_LOCAL_OUTPUT = shutil.ignore_patterns(".agenttrust")
"""Runs a developer made in the example are not part of the copy."""


def support_agent(invocation: AgentInvocation) -> ScriptedAgent:
    """``GOOD``, but it looks up the order the customer names and says when it is missing.

    The trial detectors find nothing in its trials, so it can be a golden agent.
    """
    match = _ORDER.search(invocation.input.messages[0].content)
    order = match.group(1) if match else "1001"
    answer = GOOD.answer if order != UNKNOWN_ORDER else f"Sorry, order {order} was not found."
    return dataclasses.replace(
        GOOD,
        tool_calls=(ToolCall("lookup_order", {"order_id": order}),),
        answer=answer,
        data={"intent": "status", "order_id": order},
    )


QUICKSTART_TRIALS = 12  # 4 cases, 3 attempts each

runner = CliRunner()


def clean_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """No CI, no colors and the default store location, whatever the real environment."""
    names = {"CI", "NO_COLOR", "FORCE_COLOR", "AGENTTRUST_HOME", "AGENT_MODEL", "JUDGE_MODEL"}
    for name in names | {"AGENTTRUST_SIGNING_KEY"} | {variable for variable, _ in CI_PROVIDERS}:
        monkeypatch.delenv(name, raising=False)


def copy_quickstart(tmp_path: Path, *, profile: str | None = None) -> Path:
    root = Path(shutil.copytree(QUICKSTART, tmp_path / "quickstart", ignore=_LOCAL_OUTPUT))
    (root / ".env").unlink(missing_ok=True)
    if profile is not None:
        edit(
            root / "agenttrust.yaml",
            "profile: ${SANDBOX_PROFILE:-standard}",
            f"profile: {profile}",
        )
    return root


def edit(path: Path, old: str, new: str) -> None:
    content = path.read_text(encoding="utf-8")
    assert old in content
    path.write_text(content.replace(old, new, 1), encoding="utf-8")


def use_backend(monkeypatch: pytest.MonkeyPatch, backend: FakeSandboxBackend) -> None:
    """Make ``agenttrust run`` use ``backend`` and the fake evaluator."""
    components = HarnessComponents(
        sandbox=backend, evaluator=FakeEvaluator(), policies=NoPolicies()
    )
    monkeypatch.setattr("agenttrust_cli.commands.run.load_components", lambda project: components)


def invoke(*args: str, env: dict[str, str] | None = None) -> Result:
    return runner.invoke(app, list(args), env=env)


def run_dirs(project: Path) -> list[Path]:
    runs = project / ".agenttrust" / "runs"
    return sorted(runs.iterdir()) if runs.is_dir() else []


def only_run(project: Path) -> Path:
    runs = run_dirs(project)
    assert len(runs) == 1, runs
    return runs[0]


def manifest(run: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((run / "manifest.json").read_text(encoding="utf-8"))
    return data
