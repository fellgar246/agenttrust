"""A fresh baseline re-runs the recorded commit with the candidate's plan."""

from __future__ import annotations

import os
import shutil
import subprocess
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path

import pytest
from experiment_runs import TrialSpec, make_run, persist
from project_files import MANIFEST, SUITE, ProjectFactory

from agenttrust_core.config import LoadOptions, load_project_or_raise
from agenttrust_core.errors import CompareError
from agenttrust_core.experiments import CompareOptions, compare_runs
from agenttrust_core.experiments import baseline as baseline_module
from agenttrust_core.experiments.baseline import fresh_baseline, stored_baseline_warnings
from agenttrust_core.harness.pipeline import HarnessComponents
from agenttrust_core.harness.planning import derive_seed
from agenttrust_core.models.domain import CostSummary, RunManifest, TrialRecord
from agenttrust_core.models.enums import RunStatus, RunTrigger, SandboxProfile
from agenttrust_core.testing.fakes import (
    FakeEvaluator,
    FakeSandboxBackend,
    NoPolicies,
    ScriptedAgent,
    ToolCall,
)

GIT = shutil.which("git")


_LOCK_A = "sha256:" + "ab" * 32
_LOCK_B = "sha256:" + "cd" * 32


def _with_lock(manifest: RunManifest, digest: str | None) -> RunManifest:
    run = manifest.run.model_copy(update={"cassettes_lock": digest})
    return manifest.model_copy(update={"run": run})


def test_an_old_baseline_is_warned_and_a_week_is_not() -> None:
    baseline = make_run((), started_at=datetime(2026, 1, 1, tzinfo=UTC))[0]
    candidate = make_run((), started_at=datetime(2026, 1, 11, tzinfo=UTC))[0]
    warnings = stored_baseline_warnings(baseline, candidate, max_age_days=7)
    assert warnings == ("baseline is 10 days old; consider a fresh baseline",)
    assert stored_baseline_warnings(baseline, candidate, max_age_days=10) == ()


def _with_campaigns(manifest: RunManifest, versions: dict[str, str]) -> RunManifest:
    run = manifest.run.model_copy(update={"campaign_versions": versions})
    return manifest.model_copy(update={"run": run})


def test_different_campaign_versions_are_warned() -> None:
    first = "sha256:" + "ab" * 32
    second = "sha256:" + "cd" * 32
    shared = "sha256:" + "ef" * 32
    baseline = _with_campaigns(make_run(())[0], {"security-baseline": first, "other": shared})
    changed = _with_campaigns(
        make_run(())[0], {"security-baseline": second, "other": shared, "extra": first}
    )
    warnings = stored_baseline_warnings(baseline, changed, max_age_days=365)
    assert warnings == (
        "campaign security-baseline ran different attacks or settings in baseline and candidate",
    )
    identical = stored_baseline_warnings(
        baseline,
        _with_campaigns(make_run(())[0], {"security-baseline": first, "other": shared}),
        max_age_days=365,
    )
    assert identical == ()
    assert stored_baseline_warnings(baseline, make_run(())[0], max_age_days=365) == ()


def test_different_cassette_locks_are_warned() -> None:
    baseline = make_run(())[0]
    candidate = make_run(())[0]
    different = stored_baseline_warnings(
        _with_lock(baseline, _LOCK_A), _with_lock(candidate, _LOCK_B), max_age_days=365
    )
    assert different == ("baseline and candidate replayed different cassettes",)
    one_sided = stored_baseline_warnings(_with_lock(baseline, _LOCK_A), candidate, max_age_days=365)
    assert one_sided == ("only one of baseline and candidate replayed from cassettes",)
    assert (
        stored_baseline_warnings(
            _with_lock(baseline, _LOCK_A), _with_lock(candidate, _LOCK_A), max_age_days=365
        )
        == ()
    )


def test_a_fresh_baseline_repeats_the_candidates_plan(make_project: ProjectFactory) -> None:
    if GIT is None:
        pytest.skip("git is not installed")
    root = _committed_project(make_project)
    sha = _sha(root)
    baseline = _with_commit(make_run((_trial(1),), seed=1), sha)
    candidate = make_run((_trial(1), _trial(2)), seed=11)
    store = persist(root, baseline, candidate)
    backend = FakeSandboxBackend(ScriptedAgent(tool_calls=(ToolCall("lookup_order"),)))
    fresh_id = fresh_baseline(
        store,
        root,
        baseline[0].run.id,
        candidate[0].run.id,
        HarnessComponents(sandbox=backend, evaluator=FakeEvaluator(), policies=NoPolicies()),
    )
    fresh = store.get_run(fresh_id)
    assert fresh.run.id != baseline[0].run.id
    assert fresh.run.trigger is RunTrigger.BASELINE
    assert fresh.run.baseline_of == candidate[0].run.id
    assert fresh.run.seed == 11
    assert fresh.run.status is RunStatus.COMPLETED
    assert fresh.run.sandbox_profile is SandboxProfile.STANDARD
    seeds = {record.trial.attempt: record.trial.seed for record in store.iter_trials(fresh_id)}
    assert seeds == {
        1: derive_seed(11, "smoke", "refund", 1),
        2: derive_seed(11, "smoke", "refund", 2),
    }
    assert "agenttrust-baseline-" not in _worktrees(root)


def test_a_missing_commit_removes_the_worktree(make_project: ProjectFactory) -> None:
    if GIT is None:
        pytest.skip("git is not installed")
    root = _committed_project(make_project)
    baseline = _with_commit(make_run((_trial(1),)), "a" * 40)
    candidate = make_run((_trial(1),))
    store = persist(root, baseline, candidate)
    with pytest.raises(CompareError, match="cannot check out"):
        fresh_baseline(store, root, baseline[0].run.id, candidate[0].run.id, _components())
    assert "agenttrust-baseline-" not in _worktrees(root)


def test_a_fresh_baseline_is_refused_before_checkout(tmp_path: Path) -> None:
    missing = make_run((_trial(1),))
    dirty = _with_commit(make_run((_trial(1),)), "a" * 40, dirty=True)
    priced = make_run((_trial(1),))
    recorded = _with_commit(make_run((_trial(1),)), "a" * 40)
    priced_run = priced[0].model_copy(
        update={"run": priced[0].run.model_copy(update={"cost": CostSummary(usd=Decimal("2"))})}
    )
    store = persist(tmp_path, missing, dirty, recorded, (priced_run, priced[1]))
    components = _components()
    with pytest.raises(CompareError, match="no git commit"):
        fresh_baseline(store, tmp_path, missing[0].run.id, priced_run.run.id, components)
    with pytest.raises(CompareError, match="dirty"):
        fresh_baseline(store, tmp_path, dirty[0].run.id, priced_run.run.id, components)
    with pytest.raises(CompareError, match="budget"):
        fresh_baseline(
            store,
            tmp_path,
            recorded[0].run.id,
            priced_run.run.id,
            components,
            budget_usd=Decimal("1"),
        )


def test_a_case_missing_at_the_baseline_commit_is_a_compare_error(
    make_project: ProjectFactory,
) -> None:
    if GIT is None:
        pytest.skip("git is not installed")
    root = _committed_project(make_project)
    baseline = _with_commit(make_run((_trial(1),)), _sha(root))
    candidate = make_run((TrialSpec("added-later", suite="smoke"),))
    store = persist(root, baseline, candidate)
    with pytest.raises(CompareError, match="added-later"):
        fresh_baseline(store, root, baseline[0].run.id, candidate[0].run.id, _components())
    assert "agenttrust-baseline-" not in _worktrees(root)


def test_a_fresh_run_that_does_not_complete_is_an_error(
    make_project: ProjectFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    if GIT is None:
        pytest.skip("git is not installed")
    root = _committed_project(make_project)
    baseline = _with_commit(make_run((_trial(1),)), _sha(root))
    candidate = make_run((_trial(1),))
    store = persist(root, baseline, candidate)
    failed = make_run((), status=RunStatus.FAILED)[0]
    monkeypatch.setattr(baseline_module, "execute_run", lambda *_args, **_kwargs: failed)
    with pytest.raises(CompareError, match=f"{failed.run.id} is failed"):
        fresh_baseline(store, root, baseline[0].run.id, candidate[0].run.id, _components())


def test_a_project_that_does_not_load_at_the_commit_is_named(
    make_project: ProjectFactory,
) -> None:
    if GIT is None:
        pytest.skip("git is not installed")
    root = make_project({"agenttrust.yaml": "version: 1\n"})
    _git(root, "init", "--quiet")
    _git(root, "add", "-A")
    _git(root, "commit", "--quiet", "-m", "broken")
    baseline = _with_commit(make_run((_trial(1),)), _sha(root))
    candidate = make_run((_trial(1),))
    store = persist(root, baseline, candidate)
    with pytest.raises(CompareError, match="the project does not load at"):
        fresh_baseline(store, root, baseline[0].run.id, candidate[0].run.id, _components())


def test_only_completed_runs_and_an_available_git_get_a_fresh_baseline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    old = datetime(2020, 1, 1, tzinfo=UTC)
    running = make_run((_trial(1),), status=RunStatus.RUNNING, started_at=old, heartbeat_at=old)
    recorded = _with_commit(make_run((_trial(1),)), "a" * 40)
    candidate = make_run((_trial(1),))
    store = persist(tmp_path, running, recorded, candidate)
    components = _components()
    with pytest.raises(CompareError, match="interrupted") as error:
        fresh_baseline(store, tmp_path, running[0].run.id, candidate[0].run.id, components)
    assert "only completed runs" in str(error.value)
    assert "the process ended without closing the run" in str(error.value)

    monkeypatch.setattr(baseline_module.shutil, "which", lambda _name: None)
    with pytest.raises(CompareError, match="git is required"):
        fresh_baseline(store, tmp_path, recorded[0].run.id, candidate[0].run.id, components)

    def unavailable(*_args: object, **_kwargs: object) -> None:
        raise OSError(2, "No such file or directory")

    monkeypatch.setattr(baseline_module.shutil, "which", lambda _name: "/usr/bin/git")
    monkeypatch.setattr(baseline_module.subprocess, "run", unavailable)
    with pytest.raises(CompareError, match=r"cannot check out .*: No such file or directory"):
        fresh_baseline(store, tmp_path, recorded[0].run.id, candidate[0].run.id, components)


def test_compare_stores_the_age_warning(tmp_path: Path) -> None:
    baseline = make_run((_trial(1),), started_at=datetime(2026, 1, 1, tzinfo=UTC))
    candidate = make_run((_trial(1),), started_at=datetime(2026, 1, 11, tzinfo=UTC))
    store = persist(tmp_path, baseline, candidate)
    experiment = compare_runs(
        store,
        baseline[0].run.id,
        [candidate[0].run.id],
        CompareOptions(max_age_days=7),
    )
    assert (
        "baseline is 10 days old; consider a fresh baseline"
        in experiment.comparisons[0].alignment.warnings
    )


def _trial(attempt: int) -> TrialSpec:
    return TrialSpec("refund", suite="smoke", attempt=attempt)


def _components() -> HarnessComponents:
    return HarnessComponents(
        sandbox=FakeSandboxBackend(ScriptedAgent(tool_calls=(ToolCall("lookup_order"),))),
        evaluator=FakeEvaluator(),
        policies=NoPolicies(),
    )


def _committed_project(make_project: ProjectFactory) -> Path:
    manifest = MANIFEST + "sandbox: {profile: standard}\nsuites:\n  - suites/smoke.yaml\n"
    root = make_project(
        {"agenttrust.yaml": manifest, "suites/smoke.yaml": SUITE.format(name="smoke")}
    )
    _git(root, "init", "--quiet")
    _git(root, "add", "-A")
    _git(root, "commit", "--quiet", "-m", "baseline")
    load_project_or_raise(root, LoadOptions(environ={}, dotenv=False))
    return root


def _sha(root: Path) -> str:
    result = subprocess.run(
        [GIT or "git", "-C", str(root), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


def _worktrees(root: Path) -> str:
    result = subprocess.run(
        [GIT or "git", "-C", str(root), "worktree", "list"],
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout


def _with_commit(
    run: tuple[RunManifest, tuple[TrialRecord, ...]], sha: str, *, dirty: bool = False
) -> tuple[RunManifest, tuple[TrialRecord, ...]]:
    manifest, records = run
    agent = manifest.agent_version.model_copy(update={"git_sha": sha, "git_dirty": dirty})
    return manifest.model_copy(update={"agent_version": agent}), records


def _git(root: Path, *args: str) -> None:
    env = {
        **os.environ,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.test",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.test",
    }
    subprocess.run([GIT or "git", "-C", str(root), *args], check=True, env=env, capture_output=True)


def _without_policies(manifest: RunManifest) -> RunManifest:
    run = manifest.run.model_copy(update={"policies_disabled": True})
    return manifest.model_copy(update={"run": run})


def test_a_run_without_its_policies_is_warned() -> None:
    baseline = make_run(())[0]
    candidate = make_run(())[0]
    assert stored_baseline_warnings(_without_policies(baseline), candidate, max_age_days=365) == (
        "only the baseline ran without its policies",
    )
    assert stored_baseline_warnings(baseline, _without_policies(candidate), max_age_days=365) == (
        "only the candidate ran without its policies",
    )
    both = stored_baseline_warnings(
        _without_policies(baseline), _without_policies(candidate), max_age_days=365
    )
    assert both == ()
