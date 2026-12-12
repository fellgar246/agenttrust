"""Resume skips finished trials and refuses a run that should stay closed."""

from __future__ import annotations

import json
import threading
from datetime import UTC, datetime, timedelta

import pytest
from project_files import MANIFEST, ProjectFactory

from agenttrust_core.config import LoadOptions, load_project_or_raise
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.errors import ObjectExistsError
from agenttrust_core.harness.pipeline import HarnessComponents
from agenttrust_core.harness.planning import plan_run
from agenttrust_core.harness.resume import (
    ResumeBusyError,
    claim_resume,
    config_changes,
    delete_orphan_files,
    drop_finished,
    filter_of,
    release_resume,
    resume_block,
    touch_resume_lock,
)
from agenttrust_core.harness.runner import RunOptions, execute_run
from agenttrust_core.models.domain import RunManifest
from agenttrust_core.models.enums import RunStatus, RunStopReason, SandboxProfile
from agenttrust_core.models.ids import new_id
from agenttrust_core.reporting.build import build_report
from agenttrust_core.reporting.html import render_html
from agenttrust_core.store import open_local_store
from agenttrust_core.store.base import RunUpdate
from agenttrust_core.store.blob import BlobResultStore
from agenttrust_core.store.layout import run_prefix
from agenttrust_core.store.status import STALE_AFTER
from agenttrust_core.testing.fakes import (
    FakeEvaluator,
    FakeSandboxBackend,
    NoPolicies,
    ScriptedAgent,
    ToolCall,
)

GOOD = ScriptedAgent(tool_calls=(ToolCall("lookup_order"),))


def _case(n: int) -> str:
    return (
        f"  - id: case-{n}\n    repeat: 1\n    tags: [t{n}]\n"
        "    input: {messages: [{role: user, content: hi}]}\n"
        "    tools: {mocks: {lookup_order: [{return: {ok: true}}]}}\n"
        "    expectations: [{type: tool_called, tool: lookup_order}]\n"
    )


def _project(make_project: ProjectFactory, *, cases: int = 4) -> LoadedProject:
    suite = "version: 1\nsuite: smoke\ncases:\n" + "".join(_case(n) for n in range(cases))
    manifest = MANIFEST + "sandbox: {profile: strict}\nsuites:\n  - suites/smoke.yaml\n"
    root = make_project({"agenttrust.yaml": manifest, "suites/smoke.yaml": suite})
    return load_project_or_raise(root, LoadOptions(environ={}, dotenv=False))


def _components() -> HarnessComponents:
    return HarnessComponents(
        sandbox=FakeSandboxBackend(GOOD), evaluator=FakeEvaluator(), policies=NoPolicies()
    )


def _store(project: LoadedProject) -> BlobResultStore:
    return open_local_store(project.root, environ={})


@pytest.fixture(autouse=True)
def _not_in_ci(monkeypatch: pytest.MonkeyPatch) -> None:
    for variable in ("CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "CIRCLECI"):
        monkeypatch.delenv(variable, raising=False)


class _Stop:
    def __init__(self, stop: threading.Event, after: int) -> None:
        self.stop = stop
        self.after = after
        self.finished = 0

    def run_started(self, plan: object) -> None:
        return None

    def trial_finished(self, record: object) -> None:
        self.finished += 1
        if self.finished >= self.after:
            self.stop.set()

    def run_finished(self, manifest: object) -> None:
        return None


def _keys(store: BlobResultStore, run_id: str) -> list[tuple[str, str, int, int | None]]:
    found = [
        (record.trial.suite, record.trial.test_case_id, record.trial.attempt, record.trial.seed)
        for record in store.iter_trials(run_id)
    ]
    assert len(found) == len(set(found))
    assert len({record.trial.id for record in store.iter_trials(run_id)}) == len(found)
    return sorted(found)


def _flip(digest: str) -> str:
    return digest[:-1] + ("0" if digest[-1] != "0" else "1")


def _run(project: LoadedProject, store: BlobResultStore, *, seed: int = 11) -> RunManifest:
    return execute_run(project, store, _components(), RunOptions(seed=seed, concurrency=1))


def test_a_resumed_run_matches_an_uninterrupted_run(make_project: ProjectFactory) -> None:
    project = _project(make_project)
    store = _store(project)
    full = _run(project, _store(project), seed=11)
    stop = threading.Event()
    partial = execute_run(
        project,
        store,
        _components(),
        RunOptions(seed=11, concurrency=1),
        observer=_Stop(stop, 1),
        stop=stop,
    )
    started = partial.run.started_at
    assert partial.run.status is RunStatus.CANCELLED
    assert partial.run.selection is not None
    assert filter_of(partial.run.selection).suites == frozenset()
    store.update_run(
        partial.run.id,
        RunUpdate(
            status=RunStatus.RUNNING,
            heartbeat_at=datetime.now(UTC) - STALE_AFTER - timedelta(seconds=1),
        ),
    )
    aged = store.get_run(partial.run.id)
    assert resume_block(aged.run, datetime.now(UTC)) is None
    plan = plan_run(project, seed=11, run_id=partial.run.id)
    assert plan.run_id == partial.run.id
    remaining = drop_finished(plan, list(store.iter_trials(partial.run.id)))
    assert len(remaining.trials) == 3
    stop_again = threading.Event()
    midway = execute_run(
        project,
        store,
        _components(),
        RunOptions(seed=11, concurrency=1),
        observer=_Stop(stop_again, 1),
        stop=stop_again,
        plan=remaining,
        resume=True,
        metric_plan=None,
    )
    assert len(midway.run.resumptions) == 1
    assert midway.run.stop_reason is RunStopReason.CANCELLED
    assert midway.run.started_at == started
    again = drop_finished(plan, list(store.iter_trials(partial.run.id)))
    finished = execute_run(
        project,
        store,
        _components(),
        RunOptions(seed=11, concurrency=1),
        plan=again,
        resume=True,
        metric_plan=plan,
    )
    assert finished.run.status is RunStatus.COMPLETED
    assert finished.run.stop_reason is None
    assert finished.run.started_at == started
    assert finished.run.planned_trials == 4
    assert len(finished.run.resumptions) == 2
    assert _keys(store, finished.run.id) == _keys(_store(project), full.run.id)
    page = render_html(build_report(store, finished.run.id, project=project)).decode()
    assert "Resumed 2 times, last at" in page
    once = finished.run.model_copy(update={"resumptions": finished.run.resumptions[:1]})
    once_page = render_html(
        build_report(store, finished.run.id, project=project).model_copy(update={"run": once})
    ).decode()
    assert "Resumed once, at" in once_page


def test_resume_requires_the_rebuilt_plan(make_project: ProjectFactory) -> None:
    project = _project(make_project, cases=1)
    with pytest.raises(ValueError, match="rebuilt plan"):
        execute_run(project, _store(project), _components(), resume=True)


def test_a_new_budget_ignores_what_the_run_already_spent(make_project: ProjectFactory) -> None:
    project = _project(make_project)
    store = _store(project)
    stop = threading.Event()
    partial = execute_run(
        project,
        store,
        _components(),
        RunOptions(seed=3, concurrency=1),
        observer=_Stop(stop, 1),
        stop=stop,
    )
    prior = partial.run.cost.total_usd
    assert prior > 0
    plan = plan_run(project, seed=3, run_id=partial.run.id)
    remaining = drop_finished(plan, list(store.iter_trials(partial.run.id)))
    resumed = execute_run(
        project,
        store,
        _components(),
        RunOptions(
            seed=3,
            concurrency=1,
            budget_usd=prior,
            budget_already_usd=prior,
        ),
        plan=remaining,
        resume=True,
        metric_plan=plan,
    )
    assert resumed.run.stop_reason is RunStopReason.BUDGET
    assert resumed.run.counts.total == 2


def test_stored_selection_round_trips_and_replay_is_recorded(make_project: ProjectFactory) -> None:
    project = _project(make_project, cases=1)
    live = _run(project, _store(project), seed=1)
    assert live.run.selection is not None
    assert live.run.selection.model_mode == "live"
    replay = execute_run(
        project,
        _store(project),
        _components(),
        RunOptions(seed=2, replay=True, model_mode="live"),
    )
    assert replay.run.selection is not None
    assert replay.run.selection.model_mode == "replay"
    recorded = execute_run(
        project,
        _store(project),
        _components(),
        RunOptions(seed=3, replay=True, model_mode="record"),
    )
    assert recorded.run.selection is not None
    assert recorded.run.selection.model_mode == "record"


def test_drop_finished_keeps_a_different_seed_for_the_same_attempt(
    make_project: ProjectFactory,
) -> None:
    project = _project(make_project, cases=1)
    store = _store(project)
    manifest = _run(project, store, seed=5)
    plan = plan_run(project, seed=5, run_id=manifest.run.id)
    done = plan.trials[0]
    other = done.model_copy(update={"seed": done.seed + 1, "trial_id": new_id("trl")})
    widened = plan.model_copy(update={"trials": (done, other)})
    kept = drop_finished(widened, list(store.iter_trials(manifest.run.id)))
    assert kept.trials == (other,)


def test_each_refusal_names_its_reason(make_project: ProjectFactory) -> None:
    project = _project(make_project, cases=1)
    store = _store(project)
    manifest = _run(project, store, seed=1)
    now = datetime.now(UTC)
    run = manifest.run
    assert resume_block(run, now) == ("run.resume.completed", {"run_id": run.id})

    running = run.model_copy(update={"status": RunStatus.RUNNING, "finished_at": None})
    blocked = resume_block(running, now)
    assert blocked is not None
    assert blocked[0] == "run.resume.running"
    assert blocked[1]["when"].endswith("UTC")

    stale = running.model_copy(update={"heartbeat_at": now - STALE_AFTER - timedelta(seconds=1)})
    assert resume_block(stale, now) is None
    fresh_edge = running.model_copy(update={"heartbeat_at": now - STALE_AFTER})
    assert resume_block(fresh_edge, now)[0] == "run.resume.running"

    cancelled = run.model_copy(
        update={"status": RunStatus.CANCELLED, "stop_reason": RunStopReason.CANCELLED}
    )
    assert resume_block(cancelled, now) is None
    budget = run.model_copy(update={"stop_reason": RunStopReason.BUDGET})
    assert resume_block(budget, now) is None
    timed = run.model_copy(update={"stop_reason": RunStopReason.RUN_TIMEOUT})
    assert resume_block(timed, now) is None
    fast = run.model_copy(update={"stop_reason": RunStopReason.FAIL_FAST})
    assert resume_block(fast, now)[0] == "run.resume.fail_fast"
    failed = run.model_copy(update={"status": RunStatus.FAILED, "stop_reason": None})
    assert resume_block(failed, now)[0] == "run.resume.failed"
    other = run.model_copy(
        update={"status": RunStatus.CANCELLED, "stop_reason": RunStopReason.BUDGET}
    )
    assert resume_block(other, now)[0] == "run.resume.closed"

    path = project.root / ".agenttrust" / "runs" / run.id / "manifest.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    del data["run"]["selection"]
    path.write_text(json.dumps(data), encoding="utf-8")
    old = store.get_run(run.id)
    assert old.run.selection is None
    assert resume_block(old.run, now)[0] == "run.resume.old"


def test_config_changes_name_what_differs_and_ignore_the_commit(
    make_project: ProjectFactory,
) -> None:
    project = _project(make_project, cases=1)
    manifest = _run(project, _store(project), seed=1)
    assert project.hashes is not None
    assert config_changes(project, manifest) == ()
    moved = manifest.agent_version.model_copy(update={"git_sha": "abc"})
    assert config_changes(project, manifest.model_copy(update={"agent_version": moved})) == ()

    def changed(**run_updates: object) -> tuple[str, ...]:
        edited = manifest.run.model_copy(update=run_updates)
        return config_changes(project, manifest.model_copy(update={"run": edited}))

    agent = manifest.agent_version.model_copy(
        update={"config_hash": _flip(manifest.agent_version.config_hash)}
    )
    assert config_changes(project, manifest.model_copy(update={"agent_version": agent})) == (
        "agent",
    )
    suite = manifest.run.suite_versions[0]
    assert changed(
        suite_versions=(suite.model_copy(update={"config_hash": _flip(suite.config_hash)}),)
    ) == (f"suite {suite.name}",)
    digest = manifest.agent_version.config_hash
    assert changed(campaign_versions={"security-baseline": digest}) == (
        "campaign security-baseline",
    )
    assert changed(attack_versions={"ATK-LOOKUP": digest}) == ("attack ATK-LOOKUP",)
    assert "policy set extra" in changed(policy_set_versions={"extra": digest})
    assert changed(sandbox_profile=SandboxProfile.NONE) == ("sandbox profile",)

    same = project.hashes.model_copy(update={"policy_sets": {"extra": digest}})
    matched = project.model_copy(update={"hashes": same})
    edited = manifest.run.model_copy(update={"policy_set_versions": {"extra": digest}})
    assert config_changes(matched, manifest.model_copy(update={"run": edited})) == ()
    bare = project.model_copy(update={"hashes": None})
    with pytest.raises(ValueError, match="config hashes"):
        config_changes(bare, manifest)


def test_a_second_claim_loses_and_a_stale_lock_can_be_taken(make_project: ProjectFactory) -> None:
    project = _project(make_project, cases=1)
    store = _store(project)
    run_id = new_id("run")
    now = datetime.now(UTC)
    claim_resume(store, run_id, now)
    with pytest.raises(ResumeBusyError):
        claim_resume(store, run_id, now)
    key = run_prefix(run_id) + "resume.lock"
    store.objects.put(
        key,
        (now - STALE_AFTER).isoformat().encode(),
        content_type="text/plain",
    )
    with pytest.raises(ResumeBusyError):
        claim_resume(store, run_id, now)
    store.objects.put(
        key,
        (now - STALE_AFTER - timedelta(seconds=1)).isoformat().encode(),
        content_type="text/plain",
    )
    claim_resume(store, run_id, now)
    release_resume(store, run_id)
    release_resume(store, run_id)

    store.objects.put(key, b"not-a-time", content_type="text/plain")
    with pytest.raises(ResumeBusyError):
        claim_resume(store, run_id, now)
    store.objects.put(key, b"2020-01-01T00:00:00", content_type="text/plain")
    with pytest.raises(ResumeBusyError):
        claim_resume(store, run_id, now)

    original = store.objects.put

    def refuse(key: str, data: bytes, **kwargs: object) -> object:
        if kwargs.get("if_absent"):
            raise ObjectExistsError(key)
        return original(key, data, **kwargs)

    store.objects.delete(key)
    store.objects.put = refuse  # type: ignore[method-assign]
    with pytest.raises(ResumeBusyError):
        claim_resume(store, run_id, now)
    store.objects.put = original  # type: ignore[method-assign]

    store.objects.put(
        key,
        (now - STALE_AFTER - timedelta(seconds=5)).isoformat().encode(),
        content_type="text/plain",
    )
    calls = {"n": 0}

    def race(key: str, data: bytes, **kwargs: object) -> object:
        if kwargs.get("if_absent"):
            calls["n"] += 1
            raise ObjectExistsError(key)
        return original(key, data, **kwargs)

    store.objects.put = race  # type: ignore[method-assign]
    with pytest.raises(ResumeBusyError):
        claim_resume(store, run_id, now)
    assert calls["n"] == 2


def test_orphan_traces_and_artifacts_are_removed(make_project: ProjectFactory) -> None:
    project = _project(make_project, cases=1)
    store = _store(project)
    manifest = _run(project, store, seed=1)
    run_id = manifest.run.id
    (kept,) = store.iter_trials(run_id)
    orphan = new_id("trl")
    store.write_trace(run_id, orphan, [b"{}\n"])
    store.write_artifact(run_id, f"artifacts/{orphan}/note.txt", b"orphan", "text/plain")
    store.write_artifact(run_id, f"artifacts/{kept.trial.id}/note.txt", b"kept", "text/plain")
    store.write_artifact(run_id, "reports/keep.txt", b"report", "text/plain")
    store.objects.put(
        run_prefix(run_id) + "traces/not-a-trial.jsonl", b"x", content_type="text/plain"
    )
    store.write_artifact(run_id, "artifacts/not-an-id/note.txt", b"nope", "text/plain")
    delete_orphan_files(store, run_id)
    names = {info.key for info in store.objects.list(run_prefix(run_id))}
    assert run_prefix(run_id) + f"traces/{orphan}.jsonl" not in names
    assert run_prefix(run_id) + f"artifacts/{orphan}/note.txt" not in names
    assert run_prefix(run_id) + f"artifacts/{kept.trial.id}/note.txt" in names
    assert run_prefix(run_id) + "reports/keep.txt" in names
    assert run_prefix(run_id) + "traces/not-a-trial.jsonl" in names
    assert run_prefix(run_id) + "artifacts/not-an-id/note.txt" in names
    store.open_trace(run_id, kept.trial.id)


def test_the_lock_is_refreshed_only_while_a_resume_holds_it(make_project: ProjectFactory) -> None:
    project = _project(make_project, cases=1)
    store = _store(project)
    run_id = new_id("run")
    now = datetime.now(UTC)
    touch_resume_lock(object(), run_id, now)
    touch_resume_lock(store, run_id, now)
    claim_resume(store, run_id, now)
    later = now + timedelta(seconds=30)
    key = run_prefix(run_id) + "resume.lock"
    stamp, _, holder = store.objects.get(key).decode().partition("\n")
    assert stamp == now.isoformat()
    assert holder
    touch_resume_lock(store, run_id, later)
    assert store.objects.get(key).decode() == f"{later.isoformat()}\n{holder}"


def test_two_callers_that_found_the_same_stale_lock_cannot_both_take_it(
    make_project: ProjectFactory,
) -> None:
    project = _project(make_project, cases=1)
    store = _store(project)
    run_id = new_id("run")
    now = datetime.now(UTC)
    key = run_prefix(run_id) + "resume.lock"
    stale = f"{(now - STALE_AFTER - timedelta(seconds=1)).isoformat()}\ndead".encode()
    store.objects.put(key, stale, content_type="text/plain")
    claim_resume(store, run_id, now)
    taken = store.objects.get(key)
    assert taken != stale
    # A second caller read the stale lock before the first replaced it.
    store.objects.put(key, stale, content_type="text/plain")
    with pytest.raises(ResumeBusyError):
        claim_resume(store, run_id, now)


def test_a_resume_uses_the_planned_count_when_the_manifest_omits_it(
    make_project: ProjectFactory,
) -> None:
    project = _project(make_project, cases=1)
    store = _store(project)
    manifest = _run(project, store, seed=9)
    path = project.root / ".agenttrust" / "runs" / manifest.run.id / "manifest.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["run"]["planned_trials"] = None
    data["run"]["status"] = "cancelled"
    data["run"]["stop_reason"] = "cancelled"
    path.write_text(json.dumps(data), encoding="utf-8")
    plan = plan_run(project, seed=9, run_id=manifest.run.id)
    remaining = drop_finished(plan, list(store.iter_trials(manifest.run.id)))
    assert remaining.trials == ()
    finished = execute_run(
        project,
        store,
        _components(),
        RunOptions(seed=9, concurrency=1),
        plan=remaining,
        resume=True,
        metric_plan=plan,
    )
    assert finished.run.status is RunStatus.COMPLETED
    assert finished.run.counts.total == 1
