"""``agenttrust compare`` prints the experiment and keeps trial contents out of it."""

from __future__ import annotations

import json
import shutil
from datetime import UTC, datetime
from pathlib import Path

from experiment_runs import TrialSpec, make_run, persist
from typer.testing import CliRunner

from agenttrust_cli.main import app
from agenttrust_core.models.domain import RunManifest, TrialRecord
from agenttrust_core.models.enums import TrialStatus
from agenttrust_core.store import BlobResultStore, open_local_store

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
    assert "frontier:" in output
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


def test_an_old_stored_baseline_is_warned(tmp_path: Path) -> None:
    project = _project(tmp_path)
    baseline = make_run((_spec("alpha"),), started_at=datetime(2026, 1, 1, tzinfo=UTC))
    candidate = make_run((_spec("alpha"),), started_at=datetime(2026, 1, 11, tzinfo=UTC))
    persist(project, baseline, candidate)
    code, output = _invoke(
        "compare",
        "--project",
        str(project),
        "--no-color",
        baseline[0].run.id,
        candidate[0].run.id,
    )
    assert code == 0, output
    assert "baseline is 10 days old; consider a fresh baseline" in output
    code, output = _invoke(
        "compare",
        "--project",
        str(project),
        "--no-color",
        "--max-age-days",
        "10",
        baseline[0].run.id,
        candidate[0].run.id,
    )
    assert code == 0, output
    assert "days old" not in output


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
    assert "doubles the cost" in output
    assert "no git commit" in output


def _span(span_id: str, tool: str) -> str:
    return json.dumps(
        {
            "name": "tool.call",
            "spanId": span_id,
            "attributes": {
                "agenttrust.tool.name": tool,
                "agenttrust.tool.args": SENTINEL,
                "agenttrust.tool.result": SENTINEL,
            },
        }
    )


def _traced(
    run: tuple[RunManifest, tuple[TrialRecord, ...]], lines: dict[int, str]
) -> tuple[tuple[RunManifest, tuple[TrialRecord, ...]], dict[str, str]]:
    manifest, records = run
    updated: list[TrialRecord] = []
    payloads: dict[str, str] = {}
    for record in records:
        line = lines.get(record.trial.attempt)
        if line is None:
            updated.append(record)
            continue
        trial = record.trial.model_copy(update={"trace_ref": f"traces/{record.trial.id}.jsonl"})
        updated.append(record.model_copy(update={"trial": trial}))
        payloads[record.trial.id] = line
    return (manifest, tuple(updated)), payloads


def _write(
    store: BlobResultStore,
    traced: tuple[tuple[RunManifest, tuple[TrialRecord, ...]], dict[str, str]],
) -> None:
    manifest = traced[0][0]
    for trial_id, line in traced[1].items():
        store.write_trace(manifest.run.id, trial_id, [line.encode()])


def test_a_case_trajectory_is_shown_without_its_payload(tmp_path: Path) -> None:
    project = _project(tmp_path)
    baseline = _traced(make_run((_spec("alpha"),)), {1: _span("1", "lookup_order")})
    candidate = _traced(make_run((_spec("alpha"),)), {1: _span("2", "issue_refund")})
    persist(project, baseline[0], candidate[0])
    store = open_local_store(project)
    _write(store, baseline)
    _write(store, candidate)
    code, output = _invoke(
        "compare",
        "--project",
        str(project),
        "--no-color",
        "--case",
        "smoke/alpha",
        baseline[0][0].run.id,
        candidate[0][0].run.id,
    )
    assert code == 0, output
    assert "tool lookup_order" in output
    assert "tool issue_refund" in output
    assert SENTINEL not in output
