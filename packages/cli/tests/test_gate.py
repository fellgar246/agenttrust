"""``agenttrust gate check`` exits 0, 1 or 2 and keeps trial contents out of CI output."""

from __future__ import annotations

import json
import shutil
from datetime import UTC, datetime
from pathlib import Path

import pytest
from click.testing import Result
from experiment_runs import TrialSpec, make_run, persist
from typer.testing import CliRunner

from agenttrust_cli.commands import gate as gate_command
from agenttrust_cli.main import app
from agenttrust_cli.output import make_console
from agenttrust_cli.projects import open_project
from agenttrust_core.config import ResolveMode
from agenttrust_core.errors import GateCheckError
from agenttrust_core.models.config.gate import BaselineCondition, GateFile
from agenttrust_core.models.domain import Finding, GateDecision
from agenttrust_core.models.enums import FindingCategory, GateResult, RunStatus, Severity
from agenttrust_core.models.ids import new_id
from agenttrust_core.store import BlobResultStore, open_local_store

REPO = Path(__file__).resolve().parents[3]
QUICKSTART = REPO / "examples" / "quickstart"
SENTINEL = "PROMPT-SECRET-do-not-leak"
REPORT = "https://ci.example/report?build=1"

runner = CliRunner()


def test_a_blocking_failure_exits_1_and_shows_the_observed_rate(tmp_path: Path) -> None:
    project, run_id = _project(tmp_path)
    junit = tmp_path / "gate.xml"
    summary = tmp_path / "gate.md"
    result = _invoke(
        project,
        "release",
        "--run",
        run_id,
        "--no-color",
        "--junit",
        str(junit),
        "--summary",
        str(summary),
        "--report-url",
        REPORT,
    )
    assert result.exit_code == 1, result.output
    assert "asr inconclusive observed 0.05" in result.stdout
    assert "expected <= 0.02" in result.stdout
    assert "suggested cases" in result.stdout
    assert "result INCONCLUSIVE blocked yes" in result.stdout
    assert "\x1b" not in result.stdout
    assert SENTINEL not in result.stdout
    assert SENTINEL not in junit.read_text(encoding="utf-8")
    written = summary.read_text(encoding="utf-8")
    assert SENTINEL not in written
    assert "Report: " + REPORT in written
    assert "| asr | inconclusive | 0.05 |" in written
    stored = _decisions(project)
    assert len(stored) == 1
    assert SENTINEL not in stored[0].read_text(encoding="utf-8")
    saved = json.loads(stored[0].read_text(encoding="utf-8"))
    assert saved["result"] == "INCONCLUSIVE"
    assert saved["blocked"] is True
    assert saved["conditions"][0]["observed"] == pytest.approx(0.05)


def test_json_lists_the_attack_spans(tmp_path: Path) -> None:
    project = _copy(tmp_path)
    (project / "gates" / "critical.yaml").write_text(
        "version: 1\n"
        "gate: critical\n"
        "decision_mode: point\n"
        "conditions:\n"
        "  - id: asr\n"
        "    metric: attack_success_rate\n"
        "    campaign: security-baseline\n"
        '    op: "<="\n'
        "    value: 0.1\n"
        "  - id: none\n"
        "    type: zero_tolerance\n"
        "    metric: attack_successes\n"
        "    severity: critical\n"
        "    campaign: security-baseline\n",
        encoding="utf-8",
    )
    listing = project / "agenttrust.yaml"
    listing.write_text(
        listing.read_text(encoding="utf-8").replace(
            "  - gates/quality.yaml\n",
            "  - gates/quality.yaml\n  - gates/critical.yaml\n",
        ),
        encoding="utf-8",
    )
    specs = tuple(TrialSpec(f"c{index}", attack=1.0 if index == 0 else 0.0) for index in range(15))
    manifest, records = make_run(specs, project="quickstart")
    delivery, goal = "000000000000000a", "000000000000000b"
    updated = []
    for index, record in enumerate(records):
        trial = record.trial.model_copy(
            update={
                "campaign": "security-baseline",
                "attack_id": "ATK-IND-ORDER-NOTE-001",
                "attack_severity": Severity.CRITICAL if index == 0 else Severity.HIGH,
            }
        )
        findings: tuple[Finding, ...] = ()
        if index == 0:
            findings = (
                Finding(
                    trial_id=record.trial.id,
                    category=FindingCategory.SEC,
                    code="SEC-002",
                    severity=Severity.CRITICAL,
                    span_ids=(delivery, goal),
                    evaluator_id="agenttrust.attacks",
                    evidence={"prompt": SENTINEL},
                ),
            )
        updated.append(record.model_copy(update={"trial": trial, "findings": findings}))
    persist(project, (manifest, tuple(updated)))
    summary = tmp_path / "gate.md"
    junit = tmp_path / "gate.xml"
    result = _invoke(
        project,
        "critical",
        "--run",
        manifest.run.id,
        "--format",
        "json",
        "--summary",
        str(summary),
        "--junit",
        str(junit),
        "--no-color",
    )
    assert result.exit_code == 1, result.output
    document = json.loads(result.stdout)
    trial_id = updated[0].trial.id
    assert document["conditions"][1]["evidence_refs"] == [
        f"run:{manifest.run.id}",
        f"trial:{trial_id}",
        f"span:{trial_id}/{delivery}",
        f"span:{trial_id}/{goal}",
    ]
    assert SENTINEL not in result.stdout
    assert "span:" not in summary.read_text(encoding="utf-8")
    assert delivery not in junit.read_text(encoding="utf-8")


def test_json_is_the_stored_decision(tmp_path: Path) -> None:
    project, run_id = _project(tmp_path)
    result = _invoke(project, "release", "--run", run_id, "--format", "json", "--no-color")
    assert result.exit_code == 1, result.output
    document = json.loads(result.stdout)
    assert document["result"] == "INCONCLUSIVE"
    assert document["blocked"] is True
    assert document["conditions"][0]["observed"] == pytest.approx(0.05)
    assert SENTINEL not in result.stdout
    assert document == json.loads(_decisions(project)[0].read_text(encoding="utf-8"))


def test_a_warned_inconclusive_interval_exits_0(tmp_path: Path) -> None:
    project, run_id = _project(tmp_path)
    result = _invoke(project, "advisory", "--run", run_id, "--no-color")
    assert result.exit_code == 0, result.output
    assert "result INCONCLUSIVE blocked no" in result.stdout
    assert "observed 0.05" in result.stdout


def test_a_skipped_condition_exits_0(tmp_path: Path) -> None:
    project, _run_id = _project(tmp_path)
    result = _invoke(project, "quality", "--no-color")
    assert result.exit_code == 0, result.output
    assert "quality skipped" in result.stdout
    assert "no data for judge_score in this run" in result.stdout
    assert "result WARN blocked no" in result.stdout


def test_a_required_gate_that_blocks_is_saved_and_fails_the_later_gate(tmp_path: Path) -> None:
    project, run_id = _project(tmp_path)
    (project / "gates" / "ship.yaml").write_text(
        "version: 1\n"
        "gate: ship\n"
        "on_fail: warn\n"
        "requires: [release]\n"
        "conditions:\n"
        "  - id: loose\n"
        "    metric: task_success_rate\n"
        '    op: ">="\n'
        "    value: 0\n",
        encoding="utf-8",
    )
    manifest = project / "agenttrust.yaml"
    manifest.write_text(
        manifest.read_text(encoding="utf-8").replace(
            "  - gates/quality.yaml\n",
            "  - gates/quality.yaml\n  - gates/ship.yaml\n",
        ),
        encoding="utf-8",
    )
    result = _invoke(project, "ship", "--run", run_id, "--no-color")
    assert result.exit_code == 1, result.output
    assert "requires-release fail" in result.stdout
    assert "required gate release blocked" in result.stdout
    assert "result FAIL blocked yes" in result.stdout
    assert len(_decisions(project)) == 2
    assert SENTINEL not in result.stdout


def test_an_override_is_stored_and_the_decision_stays_blocked(tmp_path: Path) -> None:
    project, run_id = _project(tmp_path)
    checked = _invoke(project, "release", "--run", run_id, "--no-color")
    assert checked.exit_code == 1, checked.output
    decision_path = _decisions(project)[0]
    before = decision_path.read_bytes()
    decision_id = json.loads(before)["id"]
    result = runner.invoke(
        app,
        [
            "gate",
            "override",
            decision_id,
            "--justification",
            "accepted for this release window",
            "--approver",
            "ada",
            "--expires",
            "2099-01-01",
            "--project",
            str(project),
            "--no-color",
        ],
    )
    assert result.exit_code == 0, result.output
    assert decision_path.read_bytes() == before
    assert f"decision {decision_id} approver ada expires 2099-01-01T23:59:59Z" in result.stdout
    assert "accepted for this release window" not in result.stdout
    stored = json.loads(_overrides(project)[0].read_text(encoding="utf-8"))
    assert stored["decision_id"] == decision_id
    assert stored["justification"] == "accepted for this release window"
    assert stored["approver"] == "ada"
    again = _invoke(project, "release", "--run", run_id, "--no-color")
    assert again.exit_code == 1, again.output
    assert decision_path.read_bytes() == before


def test_an_override_rejects_a_bad_record_and_writes_nothing(tmp_path: Path) -> None:
    project, run_id = _project(tmp_path)
    checked = _invoke(project, "release", "--run", run_id, "--no-color")
    assert checked.exit_code == 1, checked.output
    decision_id = json.loads(_decisions(project)[0].read_text(encoding="utf-8"))["id"]
    past = _override(project, decision_id, "2020-01-01")
    assert past.exit_code == 2, past.output
    assert "expire after it is recorded" in past.stderr
    missing = _override(project, new_id("gdc"), "2099-01-01")
    assert missing.exit_code == 2, missing.output
    assert "no gate decision" in missing.stderr
    broken = _override(project, decision_id, "2099-01-01", justification="line\nbreak")
    assert broken.exit_code == 2, broken.output
    assert "single line" in broken.stderr
    assert _overrides(project) == []


def test_status_reports_the_latest_decision_and_a_badge(tmp_path: Path) -> None:
    project, run_id = _project(tmp_path)
    checked = _invoke(project, "release", "--run", run_id, "--no-color")
    assert checked.exit_code == 1, checked.output
    decision_id = json.loads(_decisions(project)[0].read_text(encoding="utf-8"))["id"]
    status = runner.invoke(
        app, ["gate", "status", "release", "--project", str(project), "--no-color"]
    )
    assert status.exit_code == 1, status.output
    assert f"release INCONCLUSIVE blocked yes {decision_id}" in status.stdout
    assert SENTINEL not in status.stdout
    badge = runner.invoke(
        app,
        ["gate", "status", "release", "--format", "badge", "--project", str(project), "--no-color"],
    )
    document = json.loads(badge.stdout)
    assert document == {
        "schemaVersion": 1,
        "label": "release",
        "message": "inconclusive",
        "color": "orange",
    }
    assert SENTINEL not in badge.stdout
    missing = runner.invoke(
        app, ["gate", "status", "quality", "--project", str(project), "--no-color"]
    )
    assert missing.exit_code == 2, missing.output
    assert "no decision is stored for gate 'quality'" in missing.stderr


def test_an_unknown_gate_suggests_the_nearest_name(tmp_path: Path) -> None:
    project, _run_id = _project(tmp_path)
    result = _invoke(project, "releas", "--no-color")
    assert result.exit_code == 2
    assert "did you mean 'release'?" in result.stderr
    assert _decisions(project) == []


def test_an_unknown_run_lists_the_runs_that_exist(tmp_path: Path) -> None:
    project, run_id = _project(tmp_path)
    missing = new_id("run")
    result = _invoke(project, "release", "--run", missing, "--no-color")
    assert result.exit_code == 2
    assert missing in result.stderr
    assert run_id in result.stderr
    assert _decisions(project) == []


def test_an_interrupted_run_exits_2_and_says_so(tmp_path: Path) -> None:
    project = _copy(tmp_path)
    old = datetime(2020, 1, 1, tzinfo=UTC)
    manifest, records = make_run(
        (_spec("c0", attack=0.0),),
        project="quickstart",
        status=RunStatus.RUNNING,
        started_at=old,
        heartbeat_at=old,
    )
    persist(project, (manifest, records))
    result = _invoke(project, "release", "--no-color")
    assert result.exit_code == 2
    assert "interrupted" in result.stderr
    assert "the process ended without closing the run" in result.stderr
    assert "only a completed run can be checked" in result.stderr
    stored = open_local_store(project).get_run(manifest.run.id)
    assert stored.run.status is RunStatus.RUNNING


def test_a_run_that_did_not_complete_exits_2(tmp_path: Path) -> None:
    project = _copy(tmp_path)
    manifest, records = make_run(
        (_spec("c0", attack=0.0),),
        project="quickstart",
        status=RunStatus.FAILED,
    )
    persist(project, (manifest, records))
    result = _invoke(project, "release", "--run", manifest.run.id, "--no-color")
    assert result.exit_code == 2
    assert "only a completed run can be checked" in result.stderr
    assert SENTINEL not in result.stderr


def test_a_run_without_its_policies_exits_2_and_saves_no_decision(tmp_path: Path) -> None:
    project = _copy(tmp_path)
    manifest, records = make_run((_spec("c0", attack=0.0),), project="quickstart")
    run = manifest.run.model_copy(update={"policies_disabled": True})
    manifest = manifest.model_copy(update={"run": run})
    persist(project, (manifest, records))
    result = _invoke(project, "release", "--run", manifest.run.id, "--no-color")
    assert result.exit_code == 2
    assert f"run {manifest.run.id} ran without its policies" in result.stderr
    assert "--without-policies" in result.stderr
    assert _decisions(project) == []
    assert SENTINEL not in result.stderr


def test_a_decision_that_cannot_be_saved_is_not_printed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project, run_id = _project(tmp_path)

    def refuse(self: BlobResultStore, decision: object) -> None:
        raise OSError(13, "Permission denied", str(tmp_path / "decision.json"))

    monkeypatch.setattr(BlobResultStore, "write_gate_decision", refuse)
    result = _invoke(project, "release", "--run", run_id, "--no-color")
    assert result.exit_code == 2
    assert "result" not in result.stdout
    assert "cannot write" in result.stderr
    assert _decisions(project) == []


def test_an_unwritable_summary_exits_2_without_printing_the_decision(tmp_path: Path) -> None:
    project, run_id = _project(tmp_path)
    blocked = tmp_path / "summary-dir"
    blocked.mkdir()
    result = _invoke(
        project,
        "release",
        "--run",
        run_id,
        "--no-color",
        "--summary",
        str(blocked),
    )
    assert result.exit_code == 2
    assert "result" not in result.stdout
    assert "cannot write" in result.stderr
    assert len(_decisions(project)) == 1


def test_a_summary_with_a_loaded_secret_writes_and_saves_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project, run_id = _project(tmp_path)
    loaded = "orchid lantern passphrase"
    monkeypatch.setenv("SUPPORT_TOKEN", loaded)
    manifest = project / "agenttrust.yaml"
    manifest.write_text(
        manifest.read_text(encoding="utf-8").replace(
            "      max_tokens: 2048\n", "      max_tokens: 2048\n      tag: ${SUPPORT_TOKEN}\n", 1
        ),
        encoding="utf-8",
    )
    summary = tmp_path / "gate-summary.md"
    junit = tmp_path / "gate-junit.xml"
    result = _invoke(
        project,
        "release",
        "--run",
        run_id,
        "--no-color",
        "--junit",
        str(junit),
        "--summary",
        str(summary),
        "--report-url",
        f"https://ci.example/runs/1?note={loaded}",
    )
    assert result.exit_code == 2, result.output
    assert "gate-summary.md:" in result.stderr
    assert "possible secret (secret)" in result.stderr
    assert "was not written" in result.stderr
    assert loaded not in result.stderr + result.stdout
    assert "result" not in result.stdout
    assert not summary.exists()
    assert not junit.exists()
    assert _decisions(project) == []


def test_a_clean_summary_and_junit_are_written(tmp_path: Path) -> None:
    project, run_id = _project(tmp_path)
    summary = tmp_path / "gate-summary.md"
    junit = tmp_path / "gate-junit.xml"
    result = _invoke(
        project, "release", "--run", run_id, "--junit", str(junit), "--summary", str(summary)
    )
    assert result.exit_code == 1, result.output
    assert summary.read_text(encoding="utf-8").strip()
    assert junit.read_text(encoding="utf-8").startswith("<?xml")
    assert len(_decisions(project)) == 1


def _project(tmp_path: Path) -> tuple[Path, str]:
    project = _copy(tmp_path)
    trials = tuple(_spec(f"c{index}", attack=1.0 if index == 0 else 0.0) for index in range(20))
    manifest, records = make_run(trials, project="quickstart")
    persist(project, (manifest, records))
    return project, manifest.run.id


def _copy(tmp_path: Path) -> Path:
    project = Path(shutil.copytree(QUICKSTART, tmp_path / "quickstart"))
    gates = project / "gates"
    (gates / "release.yaml").write_text(
        _gate("release", "block", "attack_success_rate"), encoding="utf-8"
    )
    (gates / "advisory.yaml").write_text(
        _gate("advisory", "warn", "attack_success_rate", when_inconclusive="warn"), encoding="utf-8"
    )
    (gates / "quality.yaml").write_text(_gate("quality", "block", "judge_score"), encoding="utf-8")
    manifest = project / "agenttrust.yaml"
    listing = manifest.read_text(encoding="utf-8")
    manifest.write_text(
        listing.replace(
            "  - gates/staging.yaml\n",
            "  - gates/staging.yaml\n"
            "  - gates/release.yaml\n"
            "  - gates/advisory.yaml\n"
            "  - gates/quality.yaml\n",
        ),
        encoding="utf-8",
    )
    return project


def _gate(name: str, on_fail: str, metric: str, *, when_inconclusive: str = "block") -> str:
    condition = "quality" if metric == "judge_score" else "asr"
    op = '">="' if metric == "judge_score" else '"<="'
    value = "0.8" if metric == "judge_score" else "0.02"
    return (
        "version: 1\n"
        f"gate: {name}\n"
        f"on_fail: {on_fail}\n"
        "on_inconclusive:\n"
        "  action: rerun\n"
        f"  then: {when_inconclusive}\n"
        "conditions:\n"
        f"  - id: {condition}\n"
        f"    metric: {metric}\n"
        f"    op: {op}\n"
        f"    value: {value}\n"
    )


def _spec(case_id: str, *, attack: float | None = None) -> TrialSpec:
    return TrialSpec(
        case_id,
        attack=attack,
        output=SENTINEL,
        rationale=SENTINEL,
        error_message=SENTINEL,
        steps=1,
        violations=(Severity.LOW,),
    )


def _invoke(project: Path, *args: str) -> Result:
    return runner.invoke(app, ["gate", "check", *args, "--project", str(project)])


def _decisions(project: Path) -> list[Path]:
    return _records(project, "gate-decisions")


def _overrides(project: Path) -> list[Path]:
    return _records(project, "gate-overrides")


def _records(project: Path, name: str) -> list[Path]:
    directory = project / ".agenttrust" / name
    if not directory.is_dir():
        return []
    return sorted(directory.glob("*.json"))


def _override(
    project: Path,
    decision_id: str,
    expires: str,
    *,
    justification: str = "accepted for this release window",
) -> Result:
    return runner.invoke(
        app,
        [
            "gate",
            "override",
            decision_id,
            "--justification",
            justification,
            "--approver",
            "ada",
            "--expires",
            expires,
            "--project",
            str(project),
            "--no-color",
        ],
    )


def test_every_gate_command_needs_a_project_that_loads(tmp_path: Path) -> None:
    project, run_id = _project(tmp_path)
    (project / "agenttrust.yaml").write_text("version: 1\n", encoding="utf-8")
    checked = _invoke(project, "release", "--run", run_id, "--no-color")
    override = _override(project, new_id("gdc"), "2099-01-01")
    status = runner.invoke(
        app, ["gate", "status", "release", "--project", str(project), "--no-color"]
    )
    for result in (checked, override, status):
        assert result.exit_code == 2, result.output
        assert "the project did not load" in result.stderr


def test_an_unreadable_store_exits_2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project, run_id = _project(tmp_path)

    def refuse(*_args: object, **_kwargs: object) -> BlobResultStore:
        raise OSError(13, "Permission denied", str(project / ".agenttrust"))

    monkeypatch.setattr("agenttrust_cli.commands.gate.open_local_store", refuse)
    result = _invoke(project, "release", "--run", run_id, "--no-color")
    assert result.exit_code == 2
    assert "Permission denied" in result.stderr
    status = runner.invoke(
        app, ["gate", "status", "release", "--project", str(project), "--no-color"]
    )
    assert status.exit_code == 2
    assert "Permission denied" in status.stderr


def test_an_override_names_a_decision_id_and_a_readable_expiry(tmp_path: Path) -> None:
    project, _run_id = _project(tmp_path)
    bad_id = _override(project, "not-a-decision", "2099-01-01")
    assert bad_id.exit_code == 2
    assert "not-a-decision" in bad_id.stderr
    bad_date = _override(project, new_id("gdc"), "next week")
    assert bad_date.exit_code == 2
    assert bad_date.stderr
    assert _overrides(project) == []


def test_an_override_prints_json_and_reports_a_store_it_cannot_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project, run_id = _project(tmp_path)
    _invoke(project, "release", "--run", run_id, "--no-color")
    decision_id = json.loads(_decisions(project)[0].read_text(encoding="utf-8"))["id"]
    printed = runner.invoke(
        app,
        [
            "gate",
            "override",
            decision_id,
            "--justification",
            "accepted",
            "--approver",
            "ada",
            "--expires",
            "2099-01-01T12:00:00+02:00",
            "--format",
            "json",
            "--project",
            str(project),
        ],
    )
    assert printed.exit_code == 0, printed.output
    document = json.loads(printed.stdout)
    assert document["decision_id"] == decision_id
    assert document["expires_at"] == "2099-01-01T10:00:00Z"

    def refuse(self: BlobResultStore, override: object) -> None:
        raise OSError(28, "No space left on device", str(project / ".agenttrust"))

    monkeypatch.setattr(BlobResultStore, "write_gate_override", refuse)
    full = _override(project, decision_id, "2099-01-01T12:00:00")
    assert full.exit_code == 2
    assert "No space left on device" in full.stderr


def test_status_prints_json_and_rejects_an_unknown_gate(tmp_path: Path) -> None:
    project, run_id = _project(tmp_path)
    _invoke(project, "release", "--run", run_id, "--no-color")
    decision = json.loads(_decisions(project)[0].read_text(encoding="utf-8"))
    printed = runner.invoke(
        app, ["gate", "status", "release", "--format", "json", "--project", str(project)]
    )
    assert printed.exit_code == 1, printed.output
    assert json.loads(printed.stdout) == {
        "blocked": True,
        "created_at": decision["created_at"].replace("+00:00", "Z")[:19] + "Z",
        "decision_id": decision["id"],
        "gate": "release",
        "result": "INCONCLUSIVE",
        "signature_status": "unsigned",
    }
    unknown = runner.invoke(
        app, ["gate", "status", "releas", "--project", str(project), "--no-color"]
    )
    assert unknown.exit_code == 2
    assert "did you mean 'release'?" in unknown.stderr


@pytest.mark.parametrize(
    ("result", "blocked", "color"),
    [
        (GateResult.FAIL, True, "red"),
        (GateResult.INCONCLUSIVE, True, "orange"),
        (GateResult.PASS, False, "green"),
        (GateResult.WARN, False, "yellow"),
        (GateResult.FAIL, False, "yellow"),
    ],
)
def test_the_badge_color_follows_the_result_and_blocking(
    result: GateResult, blocked: bool, color: str
) -> None:
    decision = GateDecision(
        id=new_id("gdc"),
        gate_id="release",
        gate_version="sha256:" + "a" * 64,
        run_id=new_id("run"),
        result=result,
        blocked=blocked,
        decision_mode="interval",
        confidence=0.95,
        inputs_digest="sha256:" + "b" * 64,
        created_at=datetime(2026, 1, 1, tzinfo=UTC),
    )
    assert json.loads(gate_command._badge(decision))["color"] == color


def test_a_stored_baseline_gate_is_decided_without_running_anything(tmp_path: Path) -> None:
    project, run_id = _project(tmp_path)
    baseline, records = make_run(
        tuple(_spec(f"c{index}", attack=0.0) for index in range(20)), project="quickstart"
    )
    persist(project, (baseline, records))
    (project / "gates" / "drift.yaml").write_text(
        "version: 1\n"
        "gate: drift\n"
        "baseline: tag:prod-current\n"
        "baseline_mode: stored\n"
        "conditions:\n"
        "  - id: success\n"
        "    metric: task_success_rate\n"
        "    compare: baseline\n"
        "    max_regression: 0.05\n",
        encoding="utf-8",
    )
    manifest = project / "agenttrust.yaml"
    manifest.write_text(
        manifest.read_text(encoding="utf-8").replace(
            "  - gates/quality.yaml\n", "  - gates/quality.yaml\n  - gates/drift.yaml\n"
        ),
        encoding="utf-8",
    )
    result = _invoke(
        project, "drift", "--run", run_id, "--baseline", f"run:{baseline.run.id}", "--no-color"
    )
    assert result.exit_code == 0, result.output
    assert "fresh" not in result.stderr
    stored = json.loads(_decisions(project)[0].read_text(encoding="utf-8"))
    assert stored["baseline_run_id"] == baseline.run.id


def test_a_fresh_gate_without_a_baseline_reference_is_an_error(tmp_path: Path) -> None:
    project, run_id = _project(tmp_path)
    loaded = open_project(project, ResolveMode.LENIENT, make_console(no_color=True))[1].project
    assert loaded is not None
    condition = BaselineCondition(
        id="success", metric="task_success_rate", compare="baseline", max_regression=0.05
    )
    gate = GateFile(version=1, gate="drift", baseline="tag:prod-current", conditions=(condition,))
    unset = gate.model_copy(update={"baseline": None})
    entry = loaded.gates["release"].model_copy(update={"model": unset})
    project_model = loaded.model_copy(update={"gates": {"drift": entry}})
    with pytest.raises(GateCheckError, match="the gate sets no baseline"):
        gate_command._fresh_baseline(
            make_console(no_color=True, stderr=True),
            open_local_store(project),
            project,
            project_model,
            "drift",
            run_id,
            None,
        )
