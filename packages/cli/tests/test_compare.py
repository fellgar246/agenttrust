"""``agenttrust compare`` prints the experiment and keeps trial contents out of it."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from experiment_runs import TrialSpec, make_run, persist
from typer.testing import CliRunner

from agenttrust_cli.main import app
from agenttrust_core.models.enums import TrialStatus

REPO = Path(__file__).resolve().parents[3]
QUICKSTART = REPO / "examples" / "quickstart"
SENTINEL = "PROMPT-SECRET-do-not-leak"

runner = CliRunner()


def _project(tmp_path: Path) -> Path:
    return Path(shutil.copytree(QUICKSTART, tmp_path / "quickstart"))


def _invoke(*args: str) -> tuple[int, str]:
    result = runner.invoke(app, list(args))
    return result.exit_code, result.output + (result.stderr or "")


def _spec(case_id: str, *, status: TrialStatus = TrialStatus.PASSED, attempt: int = 1) -> TrialSpec:
    return TrialSpec(
        case_id,
        attempt=attempt,
        status=status,
        output=SENTINEL,
        rationale=SENTINEL,
        error_message=SENTINEL,
        steps=1,
    )


def _runs(project: Path) -> tuple[str, str]:
    baseline = make_run(
        (_spec("steady"), _spec("lost"), _spec("fixed", status=TrialStatus.FAILED), _spec("shaky"))
    )
    candidate = make_run(
        (
            _spec("steady"),
            _spec("lost", status=TrialStatus.FAILED),
            _spec("fixed"),
            _spec("shaky"),
            _spec("shaky", attempt=2, status=TrialStatus.FAILED),
        )
    )
    persist(project, baseline, candidate)
    return baseline[0].run.id, candidate[0].run.id


def test_text_and_json_list_case_changes_without_trial_contents(tmp_path: Path) -> None:
    project = _project(tmp_path)
    baseline_id, candidate_id = _runs(project)
    code, output = _invoke(
        "compare", "--project", str(project), "--no-color", baseline_id, candidate_id
    )
    assert code == 0, output
    assert "regressions: lost" in output
    assert "improvements: fixed" in output
    assert "flaky: shaky" in output
    assert "task_success_rate" in output
    assert SENTINEL not in output

    code, raw = _invoke(
        "compare",
        "--project",
        str(project),
        "--format",
        "json",
        "--no-color",
        baseline_id,
        candidate_id,
    )
    assert code == 0, raw
    payload = json.loads(raw)
    changes = {item["case_id"]: item["change"] for item in payload["comparisons"][0]["cases"]}
    shaky = next(item for item in payload["comparisons"][0]["cases"] if item["case_id"] == "shaky")
    assert changes == {
        "lost": "regression",
        "fixed": "improvement",
        "shaky": "new_flaky",
        "steady": "unchanged",
    }
    assert shaky["candidate"]["success_rate"] == 0.5
    assert SENTINEL not in raw


def test_a_missing_reference_exits_2(tmp_path: Path) -> None:
    project = _project(tmp_path)
    _baseline_id, candidate_id = _runs(project)
    code, output = _invoke(
        "compare", "--project", str(project), "--no-color", "tag:missing", candidate_id
    )
    assert code == 2
    assert "missing" in output
    assert SENTINEL not in output


def test_fresh_baseline_is_rejected(tmp_path: Path) -> None:
    project = _project(tmp_path)
    baseline_id, candidate_id = _runs(project)
    code, output = _invoke(
        "compare",
        "--project",
        str(project),
        "--no-color",
        "--fresh",
        baseline_id,
        candidate_id,
    )
    assert code == 2
    assert "not available yet" in output
