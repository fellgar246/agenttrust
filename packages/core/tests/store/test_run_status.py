"""A running run is interrupted when its last heartbeat is older than five minutes."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

from store_records import STARTED, later, make_manifest

from agenttrust_core.models.enums import RunStatus
from agenttrust_core.store import RunFilter, open_local_store
from agenttrust_core.store.status import STALE_AFTER, observed_status

_LATE = STARTED + STALE_AFTER + timedelta(seconds=1)


def test_five_minutes_is_still_running_and_one_second_more_is_interrupted(tmp_path: Path) -> None:
    manifest = make_manifest(started_at=STARTED)
    moment = {"at": STARTED + STALE_AFTER}
    store = open_local_store(tmp_path, environ={}, clock=lambda: moment["at"])
    store.create_run(manifest)

    listed = store.list_runs()
    assert [summary.status for summary in listed] == [RunStatus.RUNNING]
    assert store.get_run(manifest.run.id).run.status is RunStatus.RUNNING

    moment["at"] = _LATE
    assert [summary.status for summary in store.list_runs()] == [RunStatus.INTERRUPTED]
    assert store.get_run(manifest.run.id).run.status is RunStatus.RUNNING


def test_a_run_without_a_heartbeat_uses_started_at() -> None:
    manifest = make_manifest()
    assert manifest.run.heartbeat_at is None
    assert observed_status(manifest.run, STARTED + STALE_AFTER) is RunStatus.RUNNING
    assert observed_status(manifest.run, _LATE) is RunStatus.INTERRUPTED


def test_the_heartbeat_is_the_last_beat_when_it_is_set(tmp_path: Path) -> None:
    beat = later(30)
    manifest = make_manifest(started_at=STARTED)
    manifest = manifest.model_copy(
        update={"run": manifest.run.model_copy(update={"heartbeat_at": beat})}
    )
    store = open_local_store(tmp_path, environ={}, clock=lambda: beat + STALE_AFTER)
    store.create_run(manifest)
    assert store.list_runs()[0].status is RunStatus.RUNNING
    assert store.list_runs()[0].heartbeat_at == beat

    store._clock = lambda: beat + STALE_AFTER + timedelta(seconds=1)
    assert store.list_runs()[0].status is RunStatus.INTERRUPTED


def test_a_finished_run_is_never_interrupted(tmp_path: Path) -> None:
    moment = STARTED + timedelta(days=3)
    store = open_local_store(tmp_path, environ={}, clock=lambda: moment)
    for status in (RunStatus.COMPLETED, RunStatus.FAILED, RunStatus.CANCELLED):
        store.create_run(make_manifest(status=status, started_at=STARTED))
    assert {summary.status for summary in store.list_runs()} == {
        RunStatus.COMPLETED,
        RunStatus.FAILED,
        RunStatus.CANCELLED,
    }


def test_a_status_filter_uses_the_observed_status(tmp_path: Path) -> None:
    fresh = make_manifest(started_at=_LATE)
    fresh = fresh.model_copy(
        update={"run": fresh.run.model_copy(update={"heartbeat_at": _LATE})}
    )
    stale = make_manifest(started_at=STARTED)
    store = open_local_store(tmp_path, environ={}, clock=lambda: _LATE)
    store.create_run(stale)
    store.create_run(fresh)
    interrupted = store.list_runs(RunFilter(status=frozenset({RunStatus.INTERRUPTED})))
    assert [summary.run_id for summary in interrupted] == [stale.run.id]
    running = store.list_runs(RunFilter(status=frozenset({RunStatus.RUNNING})))
    assert [summary.run_id for summary in running] == [fresh.run.id]
