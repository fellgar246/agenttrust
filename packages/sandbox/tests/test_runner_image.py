"""The real runner image: the quickstart agent in the hardened container (needs Docker)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest
from cli_runs import clean_environment, copy_quickstart, edit, invoke, only_run

from agenttrust_core.harness import HarnessComponents
from agenttrust_core.models.enums import SandboxProfile
from agenttrust_core.testing.fakes import FakeEvaluator, NoPolicies
from agenttrust_sandbox import create_backend
from agenttrust_sandbox.container import CONTAINER_USER, LABEL_RUN

pytestmark = pytest.mark.docker


def _docker(*args: str) -> str:
    result = subprocess.run(
        ["docker", *args],  # noqa: S607
        capture_output=True,
        text=True,
        check=True,
        timeout=120,
    )
    return result.stdout.strip()


def test_the_image_has_the_sdk_and_runs_unprivileged(runner_image: str) -> None:
    script = "import agenttrust, agenttrust.runner, agenttrust_core, os; print(os.getuid())"
    uid = _docker("run", "--rm", runner_image, "python", "-c", script)
    assert uid == CONTAINER_USER.split(":")[0]


def test_the_quickstart_runs_in_the_container(
    runner_image: str,
    tmp_path: Path,
    container_profile: SandboxProfile,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clean_environment(monkeypatch)

    def components(project: Any) -> HarnessComponents:
        return HarnessComponents(
            sandbox=create_backend(project), evaluator=FakeEvaluator(), policies=NoPolicies()
        )

    monkeypatch.setattr("agenttrust_cli.commands.run.load_components", components)
    project = copy_quickstart(tmp_path, profile=container_profile.value)
    # The runner refuses a trial whose policies it cannot enforce; the policy engine is
    # not part of this test.
    edit(project / "agenttrust.yaml", "policies:\n  - policies/default.yaml\n", "")
    result = invoke("run", "--project", str(project))
    assert result.exit_code == 0, result.output
    assert result.stdout.startswith("Run completed: 12 of 12 trials passed")
    run = only_run(project)
    report = json.loads((run / "reports" / "report.json").read_text(encoding="utf-8"))
    assert report["run"]["sandbox_profile"] == container_profile.value
    spans = [
        json.loads(line)
        for path in (run / "traces").glob("*.jsonl")
        for line in path.read_text(encoding="utf-8").splitlines()
    ]
    names = [span["name"] for span in spans]
    assert names.count("agent.run") == 12
    assert names.count("tool.call") == 3 * 3 + 3 * 1 + 3 * 2 + 3 * 1
    left = _docker("ps", "-a", "--filter", f"label={LABEL_RUN}={run.name}", "-q")
    assert left == ""
