"""Authenticate actual store records through the gate CLI."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from click.testing import Result
from experiment_runs import TrialSpec, make_run, persist
from typer.testing import CliRunner

from agenttrust_cli.logs import capture_log
from agenttrust_cli.main import app
from agenttrust_core.models.ids import new_id
from agenttrust_core.store import BlobResultStore

_KEY = "orchid lantern sentinel for gate signatures"
_ENV = "AGENTTRUST_SIGNING_KEY"
runner = CliRunner()


@pytest.fixture
def signing_project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.delenv(_ENV, raising=False)
    monkeypatch.delenv("AGENTTRUST_HOME", raising=False)
    (tmp_path / "agenttrust.yaml").write_text(
        """\
version: 1
project: demo
agent:
  name: support
  entrypoint: app.main:run
  model: {provider: anthropic, name: fixture}
gates: [staging.yaml, release.yaml]
""",
        encoding="utf-8",
    )
    for name, dependency in (("staging", ""), ("release", "requires: [staging]\n")):
        (tmp_path / f"{name}.yaml").write_text(
            f"""\
version: 1
gate: {name}
{dependency}decision_mode: point
on_inconclusive: {{action: none}}
conditions:
  - {{id: success, metric: task_success_rate, op: '>=', value: 0.8}}
""",
            encoding="utf-8",
        )
    persist(tmp_path, make_run((TrialSpec("works"),)))
    return tmp_path


def _gate(project: Path, *args: str) -> Result:
    return runner.invoke(app, ["gate", *args, "--project", str(project), "--no-color"])


def _stored(project: Path, decision_id: str) -> Path:
    return project / ".agenttrust" / "gate-decisions" / f"{decision_id}.json"


def test_gate_verify_detects_an_edited_decision(
    signing_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(_ENV, _KEY)
    checked = _gate(signing_project, "check", "release", "--format", "json")
    assert checked.exit_code == 0, checked.output
    printed = json.loads(checked.stdout)
    record = _stored(signing_project, printed["id"])
    assert json.loads(record.read_bytes()) == printed
    scan = runner.invoke(
        app, ["scan", str(record), "--project", str(signing_project), "--no-color"]
    )
    assert scan.exit_code == 0, scan.output
    verified = _gate(signing_project, "verify", printed["id"])
    assert verified.exit_code == 0, verified.output
    assert "Verified signature" in verified.stdout

    printed["conditions"][0]["observed"] = 0.75
    record.write_text(json.dumps(printed), encoding="utf-8")
    altered = _gate(signing_project, "verify", printed["id"])
    assert altered.exit_code == 1
    assert "invalid signature" in altered.stderr
    assert _KEY not in altered.output


def test_gate_check_signs_the_chain_and_keeps_the_key_out_of_outputs(
    signing_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(_ENV, _KEY)
    from agenttrust_cli.commands import gate as gate_commands

    load = gate_commands.open_project

    def checked_load(*args, **kwargs):
        assert _ENV not in os.environ
        return load(*args, **kwargs)

    monkeypatch.setattr(gate_commands, "open_project", checked_load)
    xml = signing_project / "gate.xml"
    md = signing_project / "gate.md"
    checked = _gate(
        signing_project,
        "check",
        "release",
        "--format",
        "json",
        "--junit",
        str(xml),
        "--summary",
        str(md),
    )
    assert checked.exit_code == 0, checked.output
    printed = json.loads(checked.stdout)
    signed_files = list((signing_project / ".agenttrust" / "gate-decisions").glob("*.json"))
    assert len(signed_files) == 2
    digests = {}
    for path in signed_files:
        saved = json.loads(path.read_bytes())
        digests[saved["gate_id"]] = saved["inputs_digest"]
        assert saved["signature"].startswith("hmac-sha256:")
        assert _gate(signing_project, "verify", saved["id"]).exit_code == 0
    markdown = md.read_text()
    junit = xml.read_text()
    assert "Decision signature is signed" in markdown
    assert 'name="signature" value="signed"' in junit
    assert printed["signature"] not in markdown + junit
    monkeypatch.setattr(gate_commands, "open_project", load)
    status = _gate(signing_project, "status", "release", "--format", "json")
    assert status.exit_code == 0, status.output
    assert json.loads(status.stdout)["signature_status"] == "signed"
    assert _gate(signing_project, "status", "release").stdout.endswith(" signed\n")
    assert _KEY not in checked.output + markdown + junit + status.output
    assert _KEY.encode() not in b"".join(
        path.read_bytes() for path in (signing_project / ".agenttrust").rglob("*") if path.is_file()
    )
    with capture_log() as logs:
        from agenttrust_core.logging import get_logger

        get_logger("test").warning("key marker %s", _KEY)
    assert "key marker" in logs.getvalue()
    assert _KEY not in logs.getvalue()

    monkeypatch.delenv(_ENV)
    unsigned = _gate(signing_project, "check", "release", "--format", "json")
    assert unsigned.exit_code == 0, unsigned.output
    new = json.loads(unsigned.stdout)
    assert new["inputs_digest"] == digests["release"]
    assert new["signature"] is None
    assert unsigned.stderr.count("Gate decisions are unsigned") == 1
    assert all("unsigned" not in warning for warning in new["warnings"])


def test_verify_exit_codes_and_dotenv(
    signing_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (signing_project / ".env").write_text(f'{_ENV}="{_KEY}"\n', encoding="utf-8")
    unsigned = _gate(signing_project, "check", "release", "--format", "json")
    assert unsigned.exit_code == 0, unsigned.output
    entry = json.loads(unsigned.stdout)
    assert entry["signature"] is None
    assert _KEY not in unsigned.output
    missing = _gate(signing_project, "verify", entry["id"])
    assert missing.exit_code == 2
    assert "set AGENTTRUST_SIGNING_KEY" in missing.stderr

    monkeypatch.setenv(_ENV, _KEY)
    unverified = _gate(signing_project, "verify", entry["id"])
    assert unverified.exit_code == 1
    assert "unsigned" in unverified.stderr
    assert _gate(signing_project, "verify", new_id("gdc")).exit_code == 2
    assert _gate(signing_project, "verify", "latest").exit_code == 2
    assert _gate(signing_project.parent, "verify", entry["id"]).exit_code == 2
    _stored(signing_project, entry["id"]).write_text("{", encoding="utf-8")
    corrupt = _gate(signing_project, "verify", entry["id"])
    assert corrupt.exit_code == 1
    assert "not a valid stored gate decision" in corrupt.stderr

    signed = _gate(signing_project, "check", "release", "--format", "json")
    decision_id = json.loads(signed.stdout)["id"]
    monkeypatch.setenv(_ENV, "different test key for decision verification")
    wrong_key = _gate(signing_project, "verify", decision_id)
    assert wrong_key.exit_code == 1
    assert "different key identifier" in wrong_key.stderr

    monkeypatch.setenv(_ENV, "short-test-key")
    for arguments in (("verify", decision_id), ("check", "release")):
        invalid = _gate(signing_project, *arguments)
        assert invalid.exit_code == 2
        assert "32 UTF-8 bytes" in invalid.stderr
        assert "short-test-key" not in invalid.output

    monkeypatch.setenv(_ENV, _KEY)
    (signing_project / ".agenttrust" / "LAYOUT").write_text("unsupported", encoding="utf-8")
    bad_layout = _gate(signing_project, "verify", decision_id)
    assert bad_layout.exit_code == 2
    assert "unsupported layout" in bad_layout.stderr


def test_verify_reports_a_storage_error(
    signing_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def denied(_store: BlobResultStore, _decision_id: str) -> bytes:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setenv(_ENV, _KEY)
    monkeypatch.setattr(BlobResultStore, "get_gate_decision_bytes", denied)
    result = _gate(signing_project, "verify", new_id("gdc"))
    assert result.exit_code == 2
    assert "cannot read" in result.stderr
    assert _KEY not in result.output


def test_check_refuses_to_sign_a_decision_containing_the_key(
    signing_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agenttrust_cli.commands import gate as gate_commands

    original = gate_commands.check_gate

    def contaminated(*args, **kwargs):
        return original(*args, **kwargs).model_copy(update={"warnings": (_KEY,)})

    monkeypatch.setenv(_ENV, _KEY)
    output = signing_project / "unsafe.md"
    refused = _gate(
        signing_project,
        "check",
        "release",
        "--summary",
        str(output),
        "--report-url",
        "https://example.test/report?token=" + _KEY,
    )
    assert refused.exit_code == 2
    assert _KEY not in refused.output
    assert not output.exists()
    monkeypatch.setattr(gate_commands, "check_gate", contaminated)
    result = _gate(signing_project, "check", "release")
    assert result.exit_code == 2
    assert "could not be signed safely" in result.stderr
    assert _KEY not in result.output
    assert not list((signing_project / ".agenttrust" / "gate-decisions").glob("*.json"))
