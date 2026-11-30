"""``agenttrust run`` through the real ``none`` backend, with a fake agent runner."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from cli_runs import clean_environment, copy_quickstart, invoke, manifest, only_run
from sandbox_helpers import runner

from agenttrust_core.harness import HarnessComponents
from agenttrust_core.testing.fakes import FakeEvaluator, NoPolicies
from agenttrust_sandbox.backends import ProfileBackend


@pytest.fixture(autouse=True)
def _plain_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    clean_environment(monkeypatch)


def _use_sandbox(monkeypatch: pytest.MonkeyPatch, behavior: str) -> None:
    def components(project: object) -> HarnessComponents:
        root = project.root  # type: ignore[attr-defined]
        network = project.manifest.sandbox.network  # type: ignore[attr-defined]
        backend = ProfileBackend(root, network, runner_command=runner(behavior))
        return HarnessComponents(sandbox=backend, evaluator=FakeEvaluator(), policies=NoPolicies())

    monkeypatch.setattr("agenttrust_cli.commands.run.load_components", components)


def test_unsafe_local_run_of_the_quickstart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = copy_quickstart(tmp_path, profile="none")
    _use_sandbox(monkeypatch, "complete")
    result = invoke("run", "--project", str(project), "--unsafe-local")
    assert result.exit_code == 0, result.output
    assert result.stdout.startswith("Run completed: 12 of 12 trials passed")
    run = only_run(project)
    logs = sorted((run / "artifacts").glob("*/agent.log"))
    assert len(logs) == 12
    assert all(path.read_bytes() == b"agent says hello\n" for path in logs)
    report = json.loads((run / "reports" / "report.json").read_text(encoding="utf-8"))
    assert report["run"]["sandbox_profile"] == "none"
    assert manifest(run)["run"]["counts"]["passed"] == 12


def test_a_runner_that_never_starts_is_a_platform_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = copy_quickstart(tmp_path, profile="none")
    _use_sandbox(monkeypatch, "crash_before_ready")
    result = invoke("run", "--project", str(project), "--unsafe-local")
    assert result.exit_code == 1
    assert result.stdout.startswith("Run failed: 0 of 0 trials passed, 12 did not run")
