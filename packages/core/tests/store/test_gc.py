"""Runs older than the window are deleted; a run at the boundary stays."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest
from experiment_runs import TrialSpec, make_run, persist

from agenttrust_core.models.enums import RunStatus
from agenttrust_core.store.gc import gc_runs


def test_only_runs_older_than_the_window_are_deleted(tmp_path: Path) -> None:
    now = datetime(2026, 1, 21, tzinfo=UTC)
    old = make_run((TrialSpec("alpha"),), started_at=datetime(2026, 1, 13, tzinfo=UTC))
    boundary = make_run((TrialSpec("alpha"),), started_at=datetime(2026, 1, 14, tzinfo=UTC))
    recent = make_run((TrialSpec("alpha"),), started_at=datetime(2026, 1, 20, tzinfo=UTC))
    store = persist(tmp_path, old, boundary, recent)
    result = gc_runs(store, days=7, now=now)
    assert result.deleted == (old[0].run.id,)
    assert result.kept_tagged == ()
    listed = {summary.run_id for summary in store.list_runs(limit=None)}
    assert listed == {boundary[0].run.id, recent[0].run.id}


def test_an_old_run_a_tag_points_to_is_kept(tmp_path: Path) -> None:
    now = datetime(2026, 1, 21, tzinfo=UTC)
    tagged = make_run((TrialSpec("alpha"),), started_at=datetime(2026, 1, 1, tzinfo=UTC))
    untagged = make_run((TrialSpec("alpha"),), started_at=datetime(2026, 1, 2, tzinfo=UTC))
    store = persist(tmp_path, tagged, untagged)
    store.set_tag("prod-current", tagged[0].run.id)
    store.set_tag("a-older-name", tagged[0].run.id)
    result = gc_runs(store, days=7, now=now)
    assert result.deleted == (untagged[0].run.id,)
    assert result.kept_tagged == ((tagged[0].run.id, "a-older-name"),)
    assert store.get_run(tagged[0].run.id).run.id == tagged[0].run.id


def test_a_live_run_is_kept_and_an_interrupted_one_is_deleted(tmp_path: Path) -> None:
    now = datetime(2026, 1, 21, tzinfo=UTC)
    live = make_run(
        (TrialSpec("alpha"),),
        status=RunStatus.RUNNING,
        started_at=datetime(2026, 1, 1, tzinfo=UTC),
        heartbeat_at=now,
    )
    interrupted = make_run(
        (TrialSpec("alpha"),),
        status=RunStatus.RUNNING,
        started_at=datetime(2026, 1, 2, tzinfo=UTC),
        heartbeat_at=datetime(2026, 1, 2, tzinfo=UTC),
    )
    store = persist(tmp_path, live, interrupted)
    store._clock = lambda: now  # the retention clock and the liveness clock are one moment
    result = gc_runs(store, days=7, now=now)
    assert result.deleted == (interrupted[0].run.id,)
    assert store.get_run(live[0].run.id).run.status is RunStatus.RUNNING
    assert live[0].run.id not in result.deleted


def test_the_window_and_the_clock_are_checked(tmp_path: Path) -> None:
    store = persist(tmp_path)
    with pytest.raises(ValueError, match="at least 1"):
        gc_runs(store, days=0)
    with pytest.raises(ValueError, match="timezone-aware"):
        gc_runs(store, days=1, now=datetime(2026, 1, 1))
