"""``agenttrust runs list`` shows the status a reader sees, newest first."""

from __future__ import annotations

import json
import shutil
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path

import pytest
from experiment_runs import TrialSpec, make_run, persist
from typer.testing import CliRunner

from agenttrust_cli.commands.runs import _age
from agenttrust_cli.main import app
from agenttrust_core.models.domain import CostSummary, TrialCounts
from agenttrust_core.models.enums import RunStatus
from agenttrust_core.models.ids import new_id
from agenttrust_core.store.layout import manifest_key

REPO = Path(__file__).resolve().parents[3]
QUICKSTART = REPO / "examples" / "quickstart"
runner = CliRunner()


def _project(tmp_path: Path) -> Path:
    return Path(shutil.copytree(QUICKSTART, tmp_path / "quickstart"))


def _completed_and_interrupted(project: Path) -> tuple[str, str, str]:
    finished, records = make_run((TrialSpec("alpha"),), project="quickstart")
    finished = finished.model_copy(
        update={
            "run": finished.run.model_copy(
                update={
                    "counts": TrialCounts(total=12, passed=12),
                    "planned_trials": 30,
                    "cost": CostSummary(usd=Decimal("1.25")),
                }
            )
        }
    )
    old = datetime.now(UTC) - timedelta(hours=2, seconds=30)
    stale, _records = make_run(
        (),
        project="quickstart",
        status=RunStatus.RUNNING,
        started_at=old,
        heartbeat_at=old,
    )
    store = persist(project, (finished, records), (stale, ()))
    corrupt_id = new_id("run")
    store.objects.put(manifest_key(corrupt_id), b"{", content_type="application/json")
    return finished.run.id, stale.run.id, corrupt_id


def _list(project: Path, *args: str) -> tuple[int, str, str]:
    result = runner.invoke(app, ["runs", "list", *args, "--project", str(project), "--no-color"])
    return result.exit_code, result.stdout, result.stderr or ""


def test_an_empty_store_exits_0(tmp_path: Path) -> None:
    project = _project(tmp_path)
    code, stdout, stderr = _list(project)
    assert code == 0
    assert stderr == ""
    assert "no runs yet" in stdout


def test_completed_interrupted_and_corrupt_are_listed_newest_first(tmp_path: Path) -> None:
    project = _project(tmp_path)
    finished, stale, corrupt = _completed_and_interrupted(project)
    code, stdout, stderr = _list(project)
    assert code == 0, stderr
    lines = [line for line in stdout.splitlines() if line]
    assert [line.split("  ", 1)[0] for line in lines] == [corrupt, stale, finished]
    assert "corrupt" in lines[0]
    assert "interrupted" in lines[1]
    assert "last beat 2 h ago" in lines[1]
    assert "completed" in lines[2]
    assert "12/30" in lines[2]


def test_status_filters_combine_and_json_uses_the_observed_status(tmp_path: Path) -> None:
    project = _project(tmp_path)
    finished, stale, corrupt = _completed_and_interrupted(project)
    code, stdout, _stderr = _list(project, "--status", "interrupted")
    assert code == 0
    assert stale in stdout
    assert finished not in stdout
    assert corrupt not in stdout

    code, stdout, _stderr = _list(project, "--status", "interrupted", "--status", "completed")
    assert code == 0
    assert stale in stdout
    assert finished in stdout
    assert corrupt not in stdout

    code, stdout, stderr = _list(project, "--format", "json")
    assert code == 0, stderr
    rows = json.loads(stdout)
    assert [row["status"] for row in rows] == ["corrupt", "interrupted", "completed"]
    assert rows[1]["run_id"] == stale
    assert rows[2]["planned_trials"] == 30
    assert rows[2]["counts"]["total"] == 12


def test_limit_truncates_the_newest_rows(tmp_path: Path) -> None:
    project = _project(tmp_path)
    _finished, _stale, corrupt = _completed_and_interrupted(project)
    code, stdout, _stderr = _list(project, "--limit", "1")
    assert code == 0
    assert stdout.split()[0] == corrupt
    assert len(stdout.splitlines()) == 1
    assert "completed" not in stdout


def test_an_unreadable_project_exits_2(tmp_path: Path) -> None:
    project = _project(tmp_path)
    manifest = project / "agenttrust.yaml"
    manifest.chmod(0)
    try:
        code, stdout, stderr = _list(project)
    finally:
        manifest.chmod(0o644)
    assert code == 2
    assert stdout == ""
    assert "error:" in stderr


def test_a_filter_that_matches_nothing_says_so(tmp_path: Path) -> None:
    project = _project(tmp_path)
    _completed_and_interrupted(project)
    code, stdout, _stderr = _list(project, "--status", "cancelled")
    assert code == 0
    assert "no runs in the requested states" in stdout


def test_a_store_without_runs_exits_0(tmp_path: Path) -> None:
    project = _project(tmp_path)
    persist(project)
    code, stdout, _stderr = _list(project)
    assert code == 0
    assert "no runs yet" in stdout


def test_an_unreadable_store_exits_2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = _project(tmp_path)
    persist(project)

    def unreadable(*_args: object, **_kwargs: object) -> object:
        raise PermissionError(13, "Permission denied", "runs")

    monkeypatch.setattr("agenttrust_cli.commands.runs.open_local_store", unreadable)
    code, stdout, stderr = _list(project)
    assert code == 2
    assert stdout == ""
    assert "Permission denied" in stderr


@pytest.mark.parametrize(
    ("seconds", "shown"),
    [(-5, "0 s"), (59, "59 s"), (60, "1 min"), (3599, "59 min"), (3600, "1 h"), (172800, "2 d")],
)
def test_ages_use_the_largest_whole_unit(seconds: int, shown: str) -> None:
    assert _age(timedelta(seconds=seconds)) == shown
