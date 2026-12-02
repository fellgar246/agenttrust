"""A stopped run says how far it got and why it stopped."""

from __future__ import annotations

from pathlib import Path

from experiment_runs import TrialSpec, make_run, persist

from agenttrust_core.harness.metrics import trial_counts
from agenttrust_core.models.enums import RunStopReason, TrialStatus
from agenttrust_core.reporting import build_report, render_html


def test_the_verdict_names_the_stop_and_the_trials_that_ran(tmp_path: Path) -> None:
    manifest, records = make_run((TrialSpec("a"), TrialSpec("b", status=TrialStatus.FAILED)))
    counts = trial_counts(records)
    run = manifest.run.model_copy(
        update={
            "counts": counts,
            "stop_reason": RunStopReason.FAIL_FAST,
            "planned_trials": 6,
        }
    )
    manifest = manifest.model_copy(update={"run": run})
    store = persist(tmp_path, (manifest, records))
    report = build_report(store, manifest.run.id)
    assert report.stop is not None
    assert report.stop.reason is RunStopReason.FAIL_FAST
    assert (report.stop.planned, report.stop.ran) == (6, counts.total)
    page = render_html(report).decode()
    assert "Stopped (fail_fast): 2 of 6 planned trials ran." in page
