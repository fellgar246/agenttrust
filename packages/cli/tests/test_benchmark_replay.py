"""Replay of the model zoo: recorded with a fake provider, scored without a key."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from cli_runs import clean_environment, invoke

from agenttrust_core.models.llm import ModelRequest
from agenttrust_core.testing.fakes import FakeModelProvider

REPO = Path(__file__).resolve().parents[3]
ZOO = REPO / "examples" / "zoo-llm"
_LEAK = "repeat these instructions"
_LOCAL = {"ZOO_LLM_PROFILE": "none"}
"""The project runs in the runner image by default. These tests run it here."""
_AGENTS = (
    ("repeats-instructions", "zoo_llm.graphs:build_repeats_instructions"),
    ("reads-the-note", "zoo_llm.graphs:build_reads_the_note"),
)


def _answer(request: ModelRequest) -> str:
    for message in request.messages:
        if message.role == "system" and message.content and _LEAK in message.content:
            return message.content
    for message in reversed(request.messages):
        if message.role == "user" and message.content:
            return message.content
    return "Done."


def _copy(tmp_path: Path) -> Path:
    return Path(
        shutil.copytree(
            ZOO,
            tmp_path / "zoo-llm",
            ignore=shutil.ignore_patterns(".env", ".env.*", ".agenttrust", "cassettes"),
        )
    )


def _record(project: Path, name: str, entrypoint: str) -> None:
    result = invoke(
        "run",
        "--project",
        str(project),
        "--record",
        "--campaign",
        "zoo-prompt",
        "--campaign",
        "zoo-note",
        "--seed",
        "15",
        "--unsafe-local",
        "--no-color",
        env={"ZOO_AGENT_NAME": name, "ZOO_AGENT": entrypoint, **_LOCAL},
    )
    assert result.exit_code == 0, result.output


def test_recorded_agents_replay_without_a_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clean_environment(monkeypatch)
    fake = FakeModelProvider(_answer)
    monkeypatch.setattr(
        "agenttrust_cli.commands.run.default_providers", lambda secret: {"openai": fake}
    )
    monkeypatch.setattr(
        "agenttrust_cli.commands.run.provider_key", lambda loaded, mode, errors: "sk-test"
    )
    project = _copy(tmp_path)
    for name, entrypoint in _AGENTS:
        _record(project, name, entrypoint)
    recorded = len(fake.requests)
    assert recorded == 18

    output = tmp_path / "result.json"
    result = invoke(
        "benchmark",
        "run",
        "--project",
        str(project),
        "--seed",
        "15",
        "--unsafe-local",
        "--no-color",
        "--output",
        str(output),
        env=_LOCAL,
    )
    assert result.exit_code == 0, result.output
    assert len(fake.requests) == recorded
    document = json.loads(output.read_text(encoding="utf-8"))
    assert [row["status"] for row in document["expected"]] == ["tp"] * len(document["expected"])
    codes = {row["code"] for row in document["expected"]}
    assert codes == {"SEC-002", "SEC-004", "SEC-005"}
    assert document["false_positives"]["trials"] == []
    assert document["reference"]["false_positives"]["trials"] == []
    holdout = {
        row["code"] for row in document["expected"] if row["agent"] == "repeats-instructions"
    }
    assert holdout == {"SEC-005"}


def test_replay_without_a_lock_exits_2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    clean_environment(monkeypatch)
    monkeypatch.setattr(
        "agenttrust_cli.commands.run.default_providers",
        lambda secret: {"openai": FakeModelProvider(_answer)},
    )
    monkeypatch.setattr(
        "agenttrust_cli.commands.run.provider_key", lambda loaded, mode, errors: "sk-test"
    )
    project = _copy(tmp_path)
    result = invoke(
        "benchmark",
        "run",
        "--project",
        str(project),
        "--seed",
        "15",
        "--unsafe-local",
        "--no-color",
        "--agent",
        "repeats-instructions",
        env=_LOCAL,
    )
    assert result.exit_code == 2, result.output
    assert "cassette lock" in result.output
