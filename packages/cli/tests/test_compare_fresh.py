"""``agenttrust compare --fresh`` re-runs the baseline commit and compares against it."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from cli_runs import copy_quickstart
from experiment_runs import TrialSpec, make_run, persist
from typer.testing import CliRunner

from agenttrust_cli.components import Component, ComponentUnavailableError
from agenttrust_cli.main import app
from agenttrust_cli.messages import text
from agenttrust_core.errors import PluginLoadError
from agenttrust_core.harness.pipeline import HarnessComponents
from agenttrust_core.models.domain import RunManifest, TrialRecord
from agenttrust_core.models.enums import RunTrigger
from agenttrust_core.store import open_local_store
from agenttrust_core.testing.fakes import (
    FakeEvaluator,
    FakeSandboxBackend,
    NoPolicies,
    ScriptedAgent,
    ToolCall,
)

GIT = shutil.which("git")

runner = CliRunner()
pytestmark = pytest.mark.skipif(GIT is None, reason="git is not installed")


def _git(root: Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.test",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.test",
    }
    result = subprocess.run(
        [GIT or "git", "-C", str(root), *args],
        check=True,
        env=env,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


def _committed(
    run: tuple[RunManifest, tuple[TrialRecord, ...]], sha: str
) -> tuple[RunManifest, tuple[TrialRecord, ...]]:
    manifest, records = run
    agent = manifest.agent_version.model_copy(update={"git_sha": sha, "git_dirty": False})
    return manifest.model_copy(update={"agent_version": agent}), records


@pytest.mark.parametrize(
    "failure",
    [
        None,
        ComponentUnavailableError(Component("sandbox", "agenttrust_missing_sandbox", "create")),
        PluginLoadError("plugin 'checks' from sample-evaluator failed to load: ImportError"),
    ],
)
def test_fresh_compares_the_candidate_with_a_new_run_of_the_baseline_commit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: Exception | None
) -> None:
    project = copy_quickstart(tmp_path)
    _git(project, "init", "--quiet")
    _git(project, "add", "-A")
    _git(project, "commit", "--quiet", "-m", "baseline")
    sha = _git(project, "rev-parse", "HEAD")
    case = TrialSpec("refund-happy-path", suite="functional")
    baseline = _committed(make_run((case,), project="quickstart"), sha)
    candidate = make_run((case,), project="quickstart", seed=11)
    persist(project, baseline, candidate)
    components = HarnessComponents(
        sandbox=FakeSandboxBackend(ScriptedAgent(tool_calls=(ToolCall("lookup_order"),))),
        evaluator=FakeEvaluator(),
        policies=NoPolicies(),
    )

    def load(_project: object) -> HarnessComponents:
        if failure is not None:
            raise failure
        return components

    monkeypatch.setattr("agenttrust_cli.commands.run.load_components", load)

    result = runner.invoke(
        app,
        [
            "compare",
            "--project",
            str(project),
            "--no-color",
            "--fresh",
            "--format",
            "json",
            baseline[0].run.id,
            candidate[0].run.id,
        ],
    )
    if failure is not None:
        assert result.exit_code == 2, result.output
        assert str(failure) in result.stderr
        assert "agenttrust-baseline-" not in _git(project, "worktree", "list")
        return
    assert result.exit_code == 0, result.output + (result.stderr or "")
    assert text("compare.fresh_cost") in (result.stderr or "")
    experiment = json.loads(result.stdout)
    assert experiment["baseline_mode"] == "fresh"
    fresh_id = experiment["baseline_run_id"]
    assert fresh_id not in (baseline[0].run.id, candidate[0].run.id)
    fresh = open_local_store(project).get_run(fresh_id)
    assert fresh.run.trigger is RunTrigger.BASELINE
    assert fresh.run.baseline_of == candidate[0].run.id
    assert fresh.run.seed == 11
    assert "agenttrust-baseline-" not in _git(project, "worktree", "list")
