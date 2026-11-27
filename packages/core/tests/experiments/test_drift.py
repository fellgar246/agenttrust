"""Drift is a significant move between two successive scheduled runs."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest
from experiment_runs import TrialSpec, make_run, persist

from agenttrust_core.errors import CompareError
from agenttrust_core.experiments import compare_runs, detect_drift
from agenttrust_core.experiments.drift import drift_from
from agenttrust_core.models.enums import RunTrigger, TrialStatus


def test_the_latest_scheduled_runs_follow_their_start_time(tmp_path: Path) -> None:
    late = make_run(
        _trials(TrialStatus.FAILED),
        trigger=RunTrigger.SCHEDULE,
        started_at=datetime(2026, 6, 3, tzinfo=UTC),
    )
    early = make_run(
        _trials(TrialStatus.PASSED),
        trigger=RunTrigger.SCHEDULE,
        started_at=datetime(2026, 6, 1, tzinfo=UTC),
    )
    local = make_run(
        _trials(TrialStatus.FAILED),
        started_at=datetime(2026, 6, 2, tzinfo=UTC),
    )
    store = persist(tmp_path, late, early, local)
    report = detect_drift(store, project="demo")
    assert report.earlier_run_id == early[0].run.id
    assert report.later_run_id == late[0].run.id
    assert report.drifted is True
    assert any(
        change.metric == "task_success_rate" and change.direction == "down"
        for change in report.changes
    )


def test_an_unchanged_schedule_is_not_drift(tmp_path: Path) -> None:
    first = make_run(_trials(TrialStatus.PASSED), trigger=RunTrigger.SCHEDULE)
    second = make_run(_trials(TrialStatus.PASSED), trigger=RunTrigger.SCHEDULE)
    store = persist(tmp_path, first, second)
    report = detect_drift(store, project="demo")
    assert report.drifted is False
    assert report.changes == ()


def test_named_runs_do_not_need_to_be_scheduled(tmp_path: Path) -> None:
    earlier = make_run(_trials(TrialStatus.PASSED))
    later = make_run(_trials(TrialStatus.FAILED))
    store = persist(tmp_path, earlier, later)
    report = detect_drift(store, earlier=earlier[0].run.id, later=later[0].run.id)
    assert report.drifted is True
    with pytest.raises(CompareError, match="both runs"):
        detect_drift(store, earlier=earlier[0].run.id)
    with pytest.raises(CompareError, match="project"):
        detect_drift(store)


def test_one_scheduled_run_is_rejected(tmp_path: Path) -> None:
    only = make_run(_trials(TrialStatus.PASSED), trigger=RunTrigger.SCHEDULE)
    store = persist(tmp_path, only)
    with pytest.raises(CompareError, match="two completed scheduled runs"):
        detect_drift(store, project="demo")


def _trials(status: TrialStatus) -> tuple[TrialSpec, ...]:
    return tuple(TrialSpec(f"c{index}", status=status) for index in range(10))


def test_drift_reads_an_experiment_with_one_candidate(tmp_path: Path) -> None:
    runs = [make_run(_trials(TrialStatus.PASSED)) for _ in range(3)]
    store = persist(tmp_path, *runs)
    experiment = compare_runs(store, runs[0][0].run.id, [runs[1][0].run.id, runs[2][0].run.id])
    with pytest.raises(CompareError, match="one later run"):
        drift_from(experiment)
