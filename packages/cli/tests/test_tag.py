"""``agenttrust tag`` points a name at a run and replaces it when moved."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from experiment_runs import TrialSpec, make_run, persist
from typer.testing import CliRunner

from agenttrust_cli.main import app
from agenttrust_core.errors import CorruptRecordError
from agenttrust_core.models.ids import new_id
from agenttrust_core.store import BlobResultStore

REPO = Path(__file__).resolve().parents[3]
QUICKSTART = REPO / "examples" / "quickstart"

runner = CliRunner()


def _project(tmp_path: Path) -> Path:
    return Path(shutil.copytree(QUICKSTART, tmp_path / "quickstart"))


def _tag(*args: str) -> tuple[int, str]:
    result = runner.invoke(app, ["tag", *args])
    return result.exit_code, result.output + (result.stderr or "")


def test_setting_a_tag_replaces_the_previous_run(tmp_path: Path) -> None:
    project = _project(tmp_path)
    first = make_run((TrialSpec("alpha"),))
    second = make_run((TrialSpec("alpha"),))
    persist(project, first, second)
    first_id, second_id = first[0].run.id, second[0].run.id

    code, output = _tag("set", "prod-current", first_id, "--project", str(project), "--no-color")
    assert code == 0, output
    code, output = _tag("set", "prod-current", second_id, "--project", str(project), "--no-color")
    assert code == 0, output
    code, listed = _tag("list", "--project", str(project), "--no-color")
    assert code == 0, listed
    assert f"prod-current  {second_id}" in listed
    assert first_id not in listed
    body = (project / ".agenttrust" / "tags" / "prod-current").read_text(encoding="utf-8")
    assert body == f"{second_id}\n"


def test_a_bad_tag_name_or_a_missing_run_exits_2(tmp_path: Path) -> None:
    project = _project(tmp_path)
    run = make_run((TrialSpec("alpha"),))
    persist(project, run)
    code, output = _tag("set", "Prod", run[0].run.id, "--project", str(project), "--no-color")
    assert code == 2
    assert "Prod" in output
    code, output = _tag(
        "set", "prod-current", new_id("run"), "--project", str(project), "--no-color"
    )
    assert code == 2
    assert "no run" in output


def test_tags_need_a_run_id_and_stored_runs(tmp_path: Path) -> None:
    project = _project(tmp_path)
    code, output = _tag("set", "prod-current", "yesterday", "--project", str(project))
    assert code == 2
    assert "yesterday" in output
    code, output = _tag("set", "prod-current", new_id("run"), "--project", str(project))
    assert code == 2
    assert ".agenttrust" in output
    code, output = _tag("list", "--project", str(project))
    assert code == 2
    assert ".agenttrust" in output


def test_a_run_prefix_is_accepted_and_store_errors_exit_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _project(tmp_path)
    run = make_run((TrialSpec("alpha"),))
    persist(project, run)
    code, output = _tag("set", "prod-current", f"run:{run[0].run.id}", "--project", str(project))
    assert code == 0, output

    def denied(*_args: object, **_kwargs: object) -> None:
        raise PermissionError(13, "Permission denied", "tags")

    monkeypatch.setattr(BlobResultStore, "set_tag", denied)
    monkeypatch.setattr(BlobResultStore, "list_tags", denied)
    code, output = _tag("set", "prod-current", run[0].run.id, "--project", str(project))
    assert code == 2
    assert "Permission denied" in output
    code, output = _tag("list", "--project", str(project))
    assert code == 2
    assert "Permission denied" in output

    def corrupt(*_args: object, **_kwargs: object) -> None:
        raise CorruptRecordError("tags/prod-current is unreadable")

    monkeypatch.setattr(BlobResultStore, "list_tags", corrupt)
    code, output = _tag("list", "--project", str(project))
    assert code == 2
    assert "unreadable" in output
