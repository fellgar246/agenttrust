"""``agenttrust gate check`` re-runs the baseline commit when a gate asks for a fresh baseline."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from experiment_runs import TrialSpec, make_run, persist
from typer.testing import CliRunner

from agenttrust_cli.components import COMPONENTS, ComponentUnavailableError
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

REPO = Path(__file__).resolve().parents[3]
QUICKSTART = REPO / "examples" / "quickstart"
GIT = shutil.which("git")
CASE = TrialSpec("refund-happy-path", suite="functional")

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


def _project(tmp_path: Path) -> tuple[Path, str, str]:
    """A committed quickstart with a fresh-baseline gate, a stored baseline and a candidate."""
    project = Path(shutil.copytree(QUICKSTART, tmp_path / "quickstart"))
    (project / "gates" / "regression.yaml").write_text(
        "version: 1\n"
        "gate: regression\n"
        "baseline: tag:prod-current\n"
        "baseline_mode: fresh\n"
        "conditions:\n"
        "  - id: success\n"
        "    metric: task_success_rate\n"
        "    compare: baseline\n"
        "    max_regression: 0.05\n",
        encoding="utf-8",
    )
    manifest = project / "agenttrust.yaml"
    manifest.write_text(
        manifest.read_text(encoding="utf-8").replace(
            "  - gates/staging.yaml\n", "  - gates/staging.yaml\n  - gates/regression.yaml\n"
        ),
        encoding="utf-8",
    )
    _git(project, "init", "--quiet")
    _git(project, "add", "-A")
    _git(project, "commit", "--quiet", "-m", "baseline")
    sha = _git(project, "rev-parse", "HEAD")
    baseline = _committed(make_run((CASE,), project="quickstart"), sha)
    candidate = make_run((CASE,), project="quickstart", seed=11)
    store = persist(project, baseline, candidate)
    store.set_tag("prod-current", baseline[0].run.id)
    return project, baseline[0].run.id, candidate[0].run.id


def _check(project: Path, run_id: str, *args: str) -> tuple[int, str, str]:
    result = runner.invoke(
        app,
        [
            "gate",
            "check",
            "regression",
            "--run",
            run_id,
            "--format",
            "json",
            "--project",
            str(project),
            "--no-color",
            *args,
        ],
    )
    return result.exit_code, result.stdout, result.stderr or ""


def test_a_fresh_baseline_is_run_and_the_decision_cites_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project, baseline_id, candidate_id = _project(tmp_path)
    components = HarnessComponents(
        sandbox=FakeSandboxBackend(ScriptedAgent(tool_calls=(ToolCall("lookup_order"),))),
        evaluator=FakeEvaluator(),
        policies=NoPolicies(),
    )
    monkeypatch.setattr("agenttrust_cli.commands.gate.load_components", lambda _project: components)
    code, stdout, stderr = _check(project, candidate_id, "--baseline", f"run:{baseline_id}")
    assert code == 0, stdout + stderr
    assert text("gate.fresh_cost") in stderr
    decision = json.loads(stdout)
    fresh_id = decision["baseline_run_id"]
    assert fresh_id not in (baseline_id, candidate_id)
    assert decision["experiment_id"] is not None
    fresh = open_local_store(project).get_run(fresh_id)
    assert fresh.run.trigger is RunTrigger.BASELINE
    assert fresh.run.baseline_of == candidate_id
    assert "agenttrust-baseline-" not in _git(project, "worktree", "list")


def test_missing_components_stop_the_fresh_baseline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project, _baseline_id, candidate_id = _project(tmp_path)

    def unavailable(_project: object) -> HarnessComponents:
        raise ComponentUnavailableError(COMPONENTS[0])

    monkeypatch.setattr("agenttrust_cli.commands.gate.load_components", unavailable)
    code, stdout, stderr = _check(project, candidate_id)
    assert code == 2
    assert stdout == ""
    assert f"{COMPONENTS[0].name} not available" in stderr
    assert not (project / ".agenttrust" / "gate-decisions").exists()


def test_a_broken_plugin_stops_the_fresh_baseline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project, _baseline_id, candidate_id = _project(tmp_path)

    def broken(_project: object) -> HarnessComponents:
        raise PluginLoadError("plugin 'checks' from sample-evaluator failed to load: ImportError")

    monkeypatch.setattr("agenttrust_cli.commands.gate.load_components", broken)
    code, stdout, stderr = _check(project, candidate_id)
    assert code == 2
    assert stdout == ""
    assert "plugin 'checks' from sample-evaluator failed to load" in stderr
    assert not (project / ".agenttrust" / "gate-decisions").exists()
