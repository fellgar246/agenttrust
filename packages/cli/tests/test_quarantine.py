"""Exercise the quarantine CLI against an isolated project and result store."""

from __future__ import annotations

from pathlib import Path

import pytest
from experiment_runs import TrialSpec, make_run
from project_files import MANIFEST
from store_records import later
from typer.testing import CliRunner

from agenttrust_cli.main import app
from agenttrust_core.config import LoadOptions, load_project_or_raise
from agenttrust_core.models.enums import TrialStatus
from agenttrust_core.store import open_local_store

runner = CliRunner()


def _project(root: Path, *, configured: bool = True) -> Path:
    manifest = MANIFEST + ("quarantine: quarantine.yaml\n" if configured else "")
    (root / "agenttrust.yaml").write_text(manifest, encoding="utf-8")
    return root


def test_update_quarantine_and_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _project(tmp_path)
    monkeypatch.delenv("AGENTTRUST_HOME", raising=False)
    project = load_project_or_raise(root, LoadOptions(allow_missing_quarantine=True))
    assert project.hashes is not None
    store = open_local_store(root)
    command = ["quarantine", "update", "--project", str(root), "--no-color"]
    for index, status in enumerate((TrialStatus.PASSED, TrialStatus.FAILED, TrialStatus.PASSED)):
        manifest, records = make_run((TrialSpec("flaky", status=status),), started_at=later(index))
        agent = manifest.agent_version.model_copy(update={"config_hash": project.hashes.agent})
        store.create_run(manifest.model_copy(update={"agent_version": agent}))
        for record in records:
            store.write_trial(manifest.run.id, record)
    first = runner.invoke(app, command)
    assert first.exit_code == 0, first.output
    assert "Quarantined smoke/flaky" in first.stdout
    assert "compare" in first.stdout
    assert "--case smoke/flaky" in first.stdout
    assert "1 entry (1 added, 0 released)" in first.stdout
    path = root / "quarantine.yaml"
    before = path.read_bytes()
    again = runner.invoke(app, command)
    assert again.exit_code == 0, again.output
    assert "0 added, 0 released" in again.stdout
    assert path.read_bytes() == before

    loaded = load_project_or_raise(root)
    assert loaded.quarantine is not None
    candidate, records = make_run((TrialSpec("flaky", status=TrialStatus.ERROR),))
    run = candidate.run.model_copy(update={"quarantine": loaded.quarantine.model.entries})
    store.create_run(candidate.model_copy(update={"run": run}))
    for record in records:
        store.write_trial(run.id, record)
    report = runner.invoke(app, ["report", run.id, "--project", str(root), "--no-color"])
    assert report.exit_code == 0, report.output
    assert "Quarantined cases" in report.stdout
    assert "smoke/flaky: no counted trials" in report.stdout

    for index in range(3, 6):
        manifest, records = make_run(
            (TrialSpec("flaky", status=TrialStatus.PASSED),), started_at=later(index)
        )
        store.create_run(manifest.model_copy(update={"agent_version": agent}))
        for record in records:
            store.write_trial(manifest.run.id, record)
    released = runner.invoke(app, command)
    assert released.exit_code == 0, released.output
    assert "Released smoke/flaky" in released.stdout


def test_update_rejects_invalid_configuration(tmp_path: Path) -> None:
    root = _project(tmp_path, configured=False)
    command = ["quarantine", "update", "--project", str(root), "--no-color"]
    unconfigured = runner.invoke(app, command)
    assert unconfigured.exit_code == 2
    assert "quarantine: quarantine.yaml" in unconfigured.output
    manifest = root / "agenttrust.yaml"
    manifest.write_text(MANIFEST + "quarantine: quarantine.yaml\n", encoding="utf-8")
    (root / "quarantine.yaml").write_text("version: 1\nentries: false\n", encoding="utf-8")
    invalid = runner.invoke(app, command)
    assert invalid.exit_code == 2
    assert "quarantine.yaml" in invalid.output
    assert "expected a list" in invalid.output

    manifest.write_text(MANIFEST + "quarantine: missing/quarantine.yaml\n", encoding="utf-8")
    unwritable = runner.invoke(app, command)
    assert unwritable.exit_code == 2
    assert "missing" in unwritable.output


def test_update_reports_store_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from agenttrust_core.errors import CorruptRecordError

    def corrupt(_project_root: Path) -> None:
        raise CorruptRecordError("corrupt test run")

    monkeypatch.setattr("agenttrust_cli.commands.quarantine.open_local_store", corrupt)
    root = _project(tmp_path)
    result = runner.invoke(app, ["quarantine", "update", "--project", str(root), "--no-color"])
    assert result.exit_code == 2
    assert "corrupt test run" in result.output
