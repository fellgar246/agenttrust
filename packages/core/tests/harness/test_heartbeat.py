"""A live run rewrites its heartbeat until the run is closed."""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable, Coroutine
from datetime import datetime
from typing import Any

import pytest
from project_files import MANIFEST, ProjectFactory

from agenttrust_core.config import LoadOptions, load_project_or_raise
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.harness.pipeline import HarnessComponents
from agenttrust_core.harness.runner import execute_run
from agenttrust_core.models.domain import RunManifest
from agenttrust_core.models.enums import RunStatus
from agenttrust_core.store import BlobResultStore, RunUpdate, open_local_store
from agenttrust_core.testing.fakes import (
    FakeEvaluator,
    FakeSandboxBackend,
    NoPolicies,
    ScriptedAgent,
)


def _project(make_project: ProjectFactory) -> LoadedProject:
    suite = (
        "version: 1\nsuite: smoke\ncases:\n"
        "  - id: case-0\n    repeat: 1\n    tags: [t0]\n"
        "    input: {messages: [{role: user, content: hi}]}\n"
        "    tools: {mocks: {lookup_order: [{return: {ok: true}}]}}\n"
        "    expectations: [{type: tool_called, tool: lookup_order}]\n"
    )
    manifest = MANIFEST + "sandbox: {profile: strict}\nsuites:\n  - suites/smoke.yaml\n"
    root = make_project({"agenttrust.yaml": manifest, "suites/smoke.yaml": suite})
    return load_project_or_raise(root, LoadOptions(environ={}, dotenv=False))


def _components(backend: FakeSandboxBackend) -> HarnessComponents:
    return HarnessComponents(sandbox=backend, evaluator=FakeEvaluator(), policies=NoPolicies())


@pytest.fixture(autouse=True)
def _not_in_ci(monkeypatch: pytest.MonkeyPatch) -> None:
    for variable in ("CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "CIRCLECI"):
        monkeypatch.delenv(variable, raising=False)


def _spy(store: BlobResultStore) -> tuple[list[datetime], list[bool]]:
    beats: list[datetime] = []
    alive_at_close: list[bool] = []
    original = store.update_run

    def watch(run_id: str, update: RunUpdate | Callable[[RunManifest], RunUpdate]) -> RunManifest:
        if isinstance(update, RunUpdate) and update.status is not None:
            alive_at_close.append(_heartbeat_alive())
        if (
            isinstance(update, RunUpdate)
            and update.heartbeat_at is not None
            and update.status is None
            and update.counts is None
        ):
            beats.append(update.heartbeat_at)
        return original(run_id, update)

    store.update_run = watch
    return beats, alive_at_close


def _heartbeat_alive() -> bool:
    return any(
        thread.name.startswith("agenttrust-heartbeat") and thread.is_alive()
        for thread in threading.enumerate()
    )


def test_the_heartbeat_advances_and_stops_before_the_run_is_closed(
    make_project: ProjectFactory,
) -> None:
    project = _project(make_project)
    store = open_local_store(project.root, environ={})
    beats, alive_at_close = _spy(store)
    manifest = execute_run(
        project,
        store,
        _components(FakeSandboxBackend(ScriptedAgent(delay_s=0.4))),
        heartbeat_interval=0.05,
    )
    assert manifest.run.status is RunStatus.COMPLETED
    assert len(beats) >= 2
    assert beats[-1] > beats[0]
    assert alive_at_close == [False]
    assert not _heartbeat_alive()


def test_a_failed_run_stops_the_heartbeat_before_it_is_closed(
    make_project: ProjectFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _project(make_project)
    store = open_local_store(project.root, environ={})
    _beats, alive_at_close = _spy(store)

    def boom(coro: Coroutine[Any, Any, object], *_args: object, **_kwargs: object) -> None:
        coro.close()
        raise RuntimeError("trial loop failed")

    monkeypatch.setattr("agenttrust_core.harness.runner.asyncio.run", boom)
    with pytest.raises(RuntimeError, match="trial loop failed"):
        execute_run(
            project,
            store,
            _components(FakeSandboxBackend(ScriptedAgent())),
            heartbeat_interval=0.05,
        )
    assert alive_at_close == [False]
    assert not _heartbeat_alive()
    (summary,) = store.list_runs()
    assert summary.status is RunStatus.FAILED


def test_a_heartbeat_write_error_is_logged_once_and_the_run_finishes(
    make_project: ProjectFactory, caplog: pytest.LogCaptureFixture
) -> None:
    project = _project(make_project)
    store = open_local_store(project.root, environ={})
    original = store.update_run

    def fail_beat(
        run_id: str, update: RunUpdate | Callable[[RunManifest], RunUpdate]
    ) -> RunManifest:
        beat_only = (
            isinstance(update, RunUpdate)
            and update.heartbeat_at is not None
            and update.status is None
            and update.counts is None
        )
        if beat_only:
            raise OSError("disk full")
        return original(run_id, update)

    store.update_run = fail_beat
    with caplog.at_level(logging.WARNING, logger="agenttrust.harness"):
        manifest = execute_run(
            project,
            store,
            _components(FakeSandboxBackend(ScriptedAgent(delay_s=0.25))),
            heartbeat_interval=0.05,
        )
    assert manifest.run.status is RunStatus.COMPLETED
    assert [record.message for record in caplog.records if "heartbeat" in record.message] == [
        f"could not write the heartbeat for run {manifest.run.id}: disk full"
    ]


def test_a_heartbeat_interval_that_is_not_positive_is_refused_before_the_run_exists(
    make_project: ProjectFactory,
) -> None:
    project = _project(make_project)
    store = open_local_store(project.root, environ={})
    with pytest.raises(ValueError, match="heartbeat_interval must be positive"):
        execute_run(
            project,
            store,
            _components(FakeSandboxBackend(ScriptedAgent())),
            heartbeat_interval=0,
        )
    assert store.list_runs() == []
