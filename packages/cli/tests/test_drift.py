"""``agenttrust drift`` names the metrics that moved and nothing from the trials."""

from __future__ import annotations

import json
import shutil
from datetime import UTC, datetime
from pathlib import Path

import pytest
from experiment_runs import TrialSpec, make_run, persist
from typer.testing import CliRunner

from agenttrust_cli.commands import drift as drift_command
from agenttrust_cli.main import app
from agenttrust_cli.messages import text
from agenttrust_core.experiments.drift import DriftChange
from agenttrust_core.models.enums import RunTrigger, TrialStatus

REPO = Path(__file__).resolve().parents[3]
QUICKSTART = REPO / "examples" / "quickstart"
SENTINEL = "PROMPT-SECRET-do-not-leak"

runner = CliRunner()


def _project(tmp_path: Path) -> Path:
    return Path(shutil.copytree(QUICKSTART, tmp_path / "quickstart"))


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


def _drift(project: Path, *args: str) -> tuple[int, str]:
    result = runner.invoke(app, ["drift", "--project", str(project), "--no-color", *args])
    return result.exit_code, result.output + (result.stderr or "")


def test_drift_needs_stored_runs_and_a_project_or_named_runs(tmp_path: Path) -> None:
    project = _project(tmp_path)
    code, output = _drift(project)
    assert code == 2
    assert ".agenttrust" in output
    persist(project, make_run(_trials(TrialStatus.PASSED)))
    (project / "agenttrust.yaml").write_text("version: 1\n", encoding="utf-8")
    code, output = _drift(project)
    assert code == 2
    assert text("drift.no_project") in output


def test_drift_errors_exit_2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = _project(tmp_path)
    earlier, later = make_run(_trials(TrialStatus.PASSED)), make_run(_trials(TrialStatus.PASSED))
    persist(project, earlier, later)
    named = ("--earlier", earlier[0].run.id, "--later", later[0].run.id)
    code, output = _drift(project, "--confidence", "2", *named)
    assert code == 2
    assert text("compare.bad_confidence") in output
    code, output = _drift(project, "--earlier", "tag:missing", "--later", later[0].run.id)
    assert code == 2
    assert "missing" in output

    def denied(*_args: object, **_kwargs: object) -> None:
        raise PermissionError(13, "Permission denied", "experiments")

    monkeypatch.setattr("agenttrust_cli.commands.drift.detect_drift", denied)
    code, output = _drift(project, *named)
    assert code == 2
    assert "Permission denied" in output


def test_a_labelled_change_names_its_labels() -> None:
    change = DriftChange(
        metric="policy_violations", labels={"severity": "high"}, delta=0.5, direction="up"
    )
    assert drift_command._name(change) == "policy_violations{severity=high}"
