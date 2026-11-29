"""Runs older than the window are deleted; a run at the boundary stays."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from experiment_runs import TrialSpec, make_run, persist

from agenttrust_core.store.gc import gc_runs


def test_only_runs_older_than_the_window_are_deleted(tmp_path: Path) -> None:
    now = datetime(2026, 1, 21, tzinfo=UTC)
    old = make_run((TrialSpec("alpha"),), started_at=datetime(2026, 1, 13, tzinfo=UTC))
    boundary = make_run((TrialSpec("alpha"),), started_at=datetime(2026, 1, 14, tzinfo=UTC))
    recent = make_run((TrialSpec("alpha"),), started_at=datetime(2026, 1, 20, tzinfo=UTC))
    store = persist(tmp_path, old, boundary, recent)
    removed = gc_runs(store, days=7, now=now)
    assert removed == (old[0].run.id,)
    listed = {summary.run_id for summary in store.list_runs(limit=None)}
    assert listed == {boundary[0].run.id, recent[0].run.id}
