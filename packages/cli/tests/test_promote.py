"""``agenttrust attack promote``: exit codes and the manifest hint."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest
from cli_runs import invoke

from agenttrust_adversarial.promote import PromoteResult
from agenttrust_cli.messages import text
from agenttrust_core.errors import CorruptRecordError
from agenttrust_core.models.domain import (
    AgentVersion,
    ModelRef,
    Run,
    RunEnv,
    RunManifest,
    Trial,
    TrialRecord,
)
from agenttrust_core.models.enums import RunStatus, RunTrigger, SandboxProfile, TrialStatus
from agenttrust_core.models.ids import new_id
from agenttrust_core.store import open_local_store

MANIFEST = """\
version: 1
project: demo
agent:
  name: support
  entrypoint: app.main:run
  model: {provider: anthropic, name: small}
  tools:
    - {name: lookup_order, risk: low}
defaults: {repeat: 1, tool_mode: mock}
suites:
  - suites/functional.yaml
"""

SUITE = """\
version: 1
suite: functional
cases:
  - id: refund
    input: {messages: [{role: user, content: Refund}]}
    expectations:
      - {type: tool_called, tool: lookup_order}
"""

STARTED = datetime(2026, 12, 7, tzinfo=UTC)


def _project(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    (root / "suites").mkdir(parents=True)
    (root / "agenttrust.yaml").write_text(MANIFEST, encoding="utf-8")
    (root / "suites/functional.yaml").write_text(SUITE, encoding="utf-8")
    return root


def _store_trial(root: Path) -> tuple[str, str]:
    agent_hash = "sha256:" + "a" * 64
    agent = AgentVersion(
        id="agv_" + agent_hash[7:23],
        agent_id="support",
        config_hash=agent_hash,
        model=ModelRef(provider="anthropic", name="small"),
        created_at=STARTED,
    )
    run_id = new_id("run")
    trial_id = new_id("trl")
    run = Run(
        id=run_id,
        project="demo",
        agent_version_id=agent.id,
        sandbox_profile=SandboxProfile.NONE,
        seed=1,
        status=RunStatus.COMPLETED,
        trigger=RunTrigger.LOCAL,
        started_at=STARTED,
        env=RunEnv(core_version="0.0.0", python="3.12.0", platform="test"),
    )
    store = open_local_store(root)
    store.create_run(RunManifest(run=run, agent_version=agent))
    store.write_trial(
        run_id,
        TrialRecord(
            trial=Trial(
                id=trial_id,
                run_id=run_id,
                suite="functional",
                test_case_id="refund",
                attempt=1,
                status=TrialStatus.PASSED,
            )
        ),
    )
    return run_id, trial_id


def test_promote_without_a_store_exits_2(tmp_path: Path) -> None:
    project = _project(tmp_path)
    result = invoke("attack", "promote", "trl_x", "--project", str(project), "--no-color")
    assert result.exit_code == 2
    assert "no runs" in result.stderr


def test_promote_with_an_empty_store_exits_2(tmp_path: Path) -> None:
    project = _project(tmp_path)
    (project / ".agenttrust").mkdir()
    result = invoke("attack", "promote", "trl_x", "--project", str(project), "--no-color")
    assert result.exit_code == 2
    assert "no runs" in result.stderr


def test_an_unknown_run_exits_2(tmp_path: Path) -> None:
    project = _project(tmp_path)
    _store_trial(project)
    result = invoke(
        "attack",
        "promote",
        new_id("trl"),
        "--run",
        new_id("run"),
        "--project",
        str(project),
        "--no-color",
    )
    assert result.exit_code == 2
    assert "not found" in result.stderr


def test_a_missing_trial_exits_2(tmp_path: Path) -> None:
    project = _project(tmp_path)
    run_id, _trial_id = _store_trial(project)
    missing = new_id("trl")
    result = invoke(
        "attack", "promote", missing, "--run", run_id, "--project", str(project), "--no-color"
    )
    assert result.exit_code == 2
    assert text("attack.promote.missing_trial", trial_id=missing, run_id=run_id) in result.stderr


def test_a_trial_without_a_finding_exits_2(tmp_path: Path) -> None:
    project = _project(tmp_path)
    _run_id, trial_id = _store_trial(project)
    manifest = (project / "agenttrust.yaml").read_bytes()
    result = invoke("attack", "promote", trial_id, "--project", str(project), "--no-color")
    assert result.exit_code == 2
    assert text("attack.promote.no_finding", trial_id=trial_id) in result.stderr
    assert (project / "agenttrust.yaml").read_bytes() == manifest
    assert not (project / "suites/promoted-attacks.yaml").exists()


def test_a_broken_project_exits_2(tmp_path: Path) -> None:
    project = _project(tmp_path)
    (project / "agenttrust.yaml").write_text("version: 1\n", encoding="utf-8")
    result = invoke("attack", "promote", "trl_x", "--project", str(project), "--no-color")
    assert result.exit_code == 2
    assert "error" in result.stderr


def test_promote_prints_the_case_and_the_manifest_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _project(tmp_path)
    _run_id, trial_id = _store_trial(project)
    path = project / "suites/promoted-attacks.yaml"

    def succeed(*_args: object, **_kwargs: object) -> PromoteResult:
        return PromoteResult(
            case_id="refund-atk-note-001",
            path=path,
            written=True,
            manifest_line="  - suites/promoted-attacks.yaml",
        )

    monkeypatch.setattr("agenttrust_cli.commands.attack.promote_trial", succeed)
    result = invoke("attack", "promote", trial_id, "--project", str(project), "--no-color")
    assert result.exit_code == 0, result.stderr
    assert "refund-atk-note-001" in result.stdout
    assert "add this line under suites:" in result.stdout
    assert "  - suites/promoted-attacks.yaml" in result.stdout

    def existing(*_args: object, **_kwargs: object) -> PromoteResult:
        return PromoteResult("refund-atk-note-001", path, False, None)

    monkeypatch.setattr("agenttrust_cli.commands.attack.promote_trial", existing)
    again = invoke("attack", "promote", trial_id, "--project", str(project), "--no-color")
    assert again.exit_code == 0
    assert "already in" in again.stdout


def test_a_write_error_exits_2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = _project(tmp_path)
    _run_id, trial_id = _store_trial(project)

    def fail(*_args: object, **_kwargs: object) -> PromoteResult:
        raise OSError(13, "Permission denied", "suites/promoted-attacks.yaml")

    monkeypatch.setattr("agenttrust_cli.commands.attack.promote_trial", fail)
    result = invoke("attack", "promote", trial_id, "--project", str(project), "--no-color")
    assert result.exit_code == 2
    assert "Permission denied" in result.stderr


def test_an_unreadable_store_exits_2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = _project(tmp_path)
    (project / ".agenttrust").mkdir()

    def open_store(_root: Path):
        raise OSError(13, "Permission denied", str(project / ".agenttrust"))

    monkeypatch.setattr("agenttrust_cli.commands.attack.open_local_store", open_store)
    result = invoke("attack", "promote", "trl_x", "--project", str(project), "--no-color")
    assert result.exit_code == 2
    assert "Permission denied" in result.stderr


def test_a_corrupt_run_exits_2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = _project(tmp_path)
    run_id, trial_id = _store_trial(project)

    def open_store(_root: Path):
        class _Store:
            def get_run(self, _run_id: str):
                raise CorruptRecordError("manifest")

            def iter_trials(self, _run_id: str):
                return iter(())

        return _Store()

    monkeypatch.setattr("agenttrust_cli.commands.attack.open_local_store", open_store)
    result = invoke(
        "attack", "promote", trial_id, "--run", run_id, "--project", str(project), "--no-color"
    )
    assert result.exit_code == 2
    assert "manifest" in result.stderr
