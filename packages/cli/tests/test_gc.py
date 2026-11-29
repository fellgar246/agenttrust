"""``agenttrust gc`` deletes runs older than the flag or retention_days."""

from __future__ import annotations

import shutil
from datetime import UTC, datetime
from pathlib import Path

import pytest
from experiment_runs import TrialSpec, make_run, persist
from typer.testing import CliRunner

from agenttrust_cli.main import app

REPO = Path(__file__).resolve().parents[3]
QUICKSTART = REPO / "examples" / "quickstart"
runner = CliRunner()


def _project(tmp_path: Path) -> Path:
    return Path(shutil.copytree(QUICKSTART, tmp_path / "quickstart"))


def test_older_than_deletes_only_the_old_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _project(tmp_path)
    old = make_run((TrialSpec("alpha"),), started_at=datetime(2026, 1, 1, tzinfo=UTC))
    recent = make_run((TrialSpec("alpha"),), started_at=datetime(2026, 11, 20, tzinfo=UTC))
    persist(project, old, recent)
    monkeypatch.setattr(
        "agenttrust_cli.commands.gc.datetime",
        type("Clock", (), {"now": staticmethod(lambda _tz: datetime(2026, 11, 28, tzinfo=UTC))}),
    )
    result = runner.invoke(
        app, ["gc", "--older-than", "30", "--project", str(project), "--no-color"]
    )
    assert result.exit_code == 0, result.output
    assert old[0].run.id in result.output
    assert recent[0].run.id not in result.output
    assert "deleted" in result.output


def test_retention_days_is_the_window_when_the_flag_is_omitted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _project(tmp_path)
    manifest = project / "agenttrust.yaml"
    manifest.write_text(
        manifest.read_text(encoding="utf-8") + "retention_days: 7\n", encoding="utf-8"
    )
    old = make_run((TrialSpec("alpha"),), started_at=datetime(2026, 11, 1, tzinfo=UTC))
    persist(project, old)
    monkeypatch.setattr(
        "agenttrust_cli.commands.gc.datetime",
        type("Clock", (), {"now": staticmethod(lambda _tz: datetime(2026, 11, 28, tzinfo=UTC))}),
    )
    result = runner.invoke(app, ["gc", "--project", str(project), "--no-color"])
    assert result.exit_code == 0, result.output
    assert old[0].run.id in result.output


def test_gc_without_a_window_fails(tmp_path: Path) -> None:
    project = _project(tmp_path)
    result = runner.invoke(app, ["gc", "--project", str(project), "--no-color"])
    output = result.output + (result.stderr or "")
    assert result.exit_code == 2, output
    assert "retention_days" in output


def _old_run(project: Path) -> str:
    old = make_run((TrialSpec("alpha"),), started_at=datetime(2026, 1, 1, tzinfo=UTC))
    persist(project, old)
    return old[0].run.id


def _gc(project: Path) -> tuple[int, str]:
    result = runner.invoke(
        app, ["gc", "--older-than", "30", "--project", str(project), "--no-color"]
    )
    return result.exit_code, result.output + (result.stderr or "")


def test_a_tagged_run_is_kept_and_named(tmp_path: Path) -> None:
    from agenttrust_core.store import open_local_store

    project = _project(tmp_path)
    run_id = _old_run(project)
    open_local_store(project, environ={}).set_tag("prod-current", run_id)
    code, output = _gc(project)
    assert code == 0, output
    assert f"kept {run_id}: tag prod-current points to it" in output
    assert "deleted" not in output


def test_a_project_without_a_store_has_nothing_to_delete(tmp_path: Path) -> None:
    code, output = _gc(_project(tmp_path))
    assert code == 0, output
    assert "no runs older than 30 days" in output


def test_a_store_with_only_recent_runs_has_nothing_to_delete(tmp_path: Path) -> None:
    project = _project(tmp_path)
    persist(project, make_run((TrialSpec("alpha"),), started_at=datetime.now(UTC)))
    code, output = _gc(project)
    assert code == 0, output
    assert "no runs older than 30 days" in output


def test_a_corrupt_record_stops_gc(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from agenttrust_core.errors import CorruptRecordError

    project = _project(tmp_path)
    _old_run(project)

    def corrupt(*_args: object, **_kwargs: object) -> None:
        raise CorruptRecordError("tag 'prod' does not contain a run id")

    monkeypatch.setattr("agenttrust_cli.commands.gc.gc_runs", corrupt)
    code, output = _gc(project)
    assert code == 2
    assert "does not contain a run id" in output


def test_an_unreadable_store_stops_gc(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = _project(tmp_path)
    _old_run(project)

    def unreadable(*_args: object, **_kwargs: object) -> None:
        raise PermissionError(13, "Permission denied", "runs")

    monkeypatch.setattr("agenttrust_cli.commands.gc.gc_runs", unreadable)
    code, output = _gc(project)
    assert code == 2
    assert "Permission denied" in output
