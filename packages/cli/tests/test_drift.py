"""``agenttrust drift`` names the metrics that moved and nothing from the trials."""

from __future__ import annotations

import json
import shutil
from datetime import UTC, datetime
from pathlib import Path

from experiment_runs import TrialSpec, make_run, persist
from typer.testing import CliRunner

from agenttrust_cli.main import app
from agenttrust_core.models.enums import RunTrigger, TrialStatus

REPO = Path(__file__).resolve().parents[3]
QUICKSTART = REPO / "examples" / "quickstart"
SENTINEL = "PROMPT-SECRET-do-not-leak"

runner = CliRunner()


def test_a_scheduled_drop_is_reported_without_trial_contents(tmp_path: Path) -> None:
    project = Path(shutil.copytree(QUICKSTART, tmp_path / "quickstart"))
    early = make_run(
        _trials(TrialStatus.PASSED),
        project="quickstart",
        trigger=RunTrigger.SCHEDULE,
        started_at=datetime(2026, 6, 1, tzinfo=UTC),
    )
    late = make_run(
        _trials(TrialStatus.FAILED),
        project="quickstart",
        trigger=RunTrigger.SCHEDULE,
        started_at=datetime(2026, 6, 2, tzinfo=UTC),
    )
    persist(project, early, late)
    result = runner.invoke(app, ["drift", "--project", str(project), "--no-color"])
    output = result.output + (result.stderr or "")
    assert result.exit_code == 0, output
    assert "drift: yes" in output
    assert "task_success_rate down" in output
    assert SENTINEL not in output

    result = runner.invoke(
        app, ["drift", "--project", str(project), "--format", "json", "--no-color"]
    )
    raw = result.output + (result.stderr or "")
    assert result.exit_code == 0, raw
    payload = json.loads(raw)
    assert payload["drifted"] is True
    assert payload["earlier_run_id"] == early[0].run.id
    assert SENTINEL not in raw


def test_local_runs_are_not_a_schedule(tmp_path: Path) -> None:
    project = Path(shutil.copytree(QUICKSTART, tmp_path / "quickstart"))
    persist(
        project,
        make_run(_trials(TrialStatus.PASSED), project="quickstart"),
        make_run(_trials(TrialStatus.FAILED), project="quickstart"),
    )
    result = runner.invoke(app, ["drift", "--project", str(project), "--no-color"])
    output = result.output + (result.stderr or "")
    assert result.exit_code == 2
    assert "scheduled" in output
    assert SENTINEL not in output


def _trials(status: TrialStatus) -> tuple[TrialSpec, ...]:
    return tuple(
        TrialSpec(
            f"c{index}",
            status=status,
            output=SENTINEL,
            rationale=SENTINEL,
            error_message=SENTINEL,
        )
        for index in range(10)
    )
