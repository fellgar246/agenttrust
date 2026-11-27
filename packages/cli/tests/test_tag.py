"""``agenttrust tag`` points a name at a run and replaces it when moved."""

from __future__ import annotations

import shutil
from pathlib import Path

from experiment_runs import TrialSpec, make_run, persist
from typer.testing import CliRunner

from agenttrust_cli.main import app
from agenttrust_core.models.ids import new_id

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
