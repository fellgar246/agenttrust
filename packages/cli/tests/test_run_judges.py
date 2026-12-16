"""``agenttrust run`` with an LLM judge: recorded, replayed, locked and summed apart."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from typing import Any

import pytest
from cli_runs import (
    clean_environment,
    copy_quickstart,
    invoke,
    manifest,
    run_dirs,
    support_agent,
)

from agenttrust_cli.commands.run import _secret_reader
from agenttrust_core.config import LoadOptions, load_project_or_raise
from agenttrust_core.evaluators import create_evaluator
from agenttrust_core.harness import HarnessComponents
from agenttrust_core.judges import SYSTEM_PROMPT
from agenttrust_core.llm.lock import LOCK_NAME
from agenttrust_core.models.execution import AgentInvocation
from agenttrust_core.models.llm import ModelRequest
from agenttrust_core.redaction import Redactor
from agenttrust_core.testing.fakes import (
    FakeModelProvider,
    FakeSandboxBackend,
    NoPolicies,
    ScriptedAgent,
)


def _thinking(invocation: AgentInvocation) -> ScriptedAgent:
    """The support agent, asking the model once so every case has a cassette."""
    return dataclasses.replace(support_agent(invocation), model_prompts=("answer",))


CRITERIA = ("confirms-refund", "states-amount", "gives-reference", "says-when", "verified-first")
JUDGE_CASSETTE = Path("cassettes") / "judges" / "functional" / "refund-happy-path.jsonl"


def _answer(request: ModelRequest) -> str:
    if request.messages[0].content == SYSTEM_PROMPT:
        verdicts = [{"id": item, "met": True, "rationale": "shown"} for item in CRITERIA]
        return json.dumps({"criteria": verdicts})
    return "Refunded $42; reference R-1001."


@pytest.fixture
def provider(monkeypatch: pytest.MonkeyPatch) -> FakeModelProvider:
    clean_environment(monkeypatch)
    fake = FakeModelProvider(_answer)
    monkeypatch.setattr(
        "agenttrust_cli.commands.run.default_providers", lambda secret: {"anthropic": fake}
    )

    def components(loaded: Any) -> HarnessComponents:
        return HarnessComponents(
            sandbox=FakeSandboxBackend(_thinking),
            evaluator=create_evaluator(loaded),
            policies=NoPolicies(),
        )

    monkeypatch.setattr("agenttrust_cli.commands.run.load_components", components)
    return fake


def _judge_scores(run: Path) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    for path in sorted((run / "trials").glob("*.json")):
        record = json.loads(path.read_text(encoding="utf-8"))
        found.extend(score for score in record["scores"] if score.get("judge"))
    return found


def _run(project: Path, *args: str) -> Any:
    return invoke("run", "--project", str(project), "--no-color", *args)


def _judge_requests(provider: FakeModelProvider) -> int:
    return sum(1 for item in provider.requests if item.messages[0].content == SYSTEM_PROMPT)


def test_a_recorded_judge_replays_from_its_locked_cassette(
    tmp_path: Path, provider: FakeModelProvider
) -> None:
    project = copy_quickstart(tmp_path)
    recorded = _run(project, "--record")
    assert recorded.exit_code == 0, recorded.output
    assert "LLM judges: 3 expectation(s) scored" in recorded.stdout
    assert (project / JUDGE_CASSETTE).is_file()
    lock = json.loads((project / "cassettes" / LOCK_NAME).read_text(encoding="utf-8"))
    assert "judges/functional/refund-happy-path.jsonl" in lock["cassettes"]
    scores = _judge_scores(run_dirs(project)[0])
    assert len(scores) == 3
    assert {score["judge"]["source"] for score in scores} == {"live"}
    assert all(score["passed"] is True and score["value"] == 1.0 for score in scores)
    cost = manifest(run_dirs(project)[0])["run"]["cost"]
    assert cost["judgments"] == 3
    asked = _judge_requests(provider)
    assert asked == 3

    replayed = _run(project, "--model-mode", "replay")
    assert replayed.exit_code == 0, replayed.output
    assert _judge_requests(provider) == asked  # the judge was not called again
    scores = _judge_scores(run_dirs(project)[1])
    assert {score["judge"]["source"] for score in scores} == {"replay"}
    cost = manifest(run_dirs(project)[1])["run"]["cost"]
    assert (cost["judge_usd"], cost["judgments"]) == ("0", 3)
    assert "LLM judges: 3 expectation(s) scored, $0.0000 spent" in replayed.stdout


def test_a_hand_edited_judge_cassette_stops_the_replay(
    tmp_path: Path, provider: FakeModelProvider
) -> None:
    project = copy_quickstart(tmp_path)
    assert _run(project, "--record").exit_code == 0
    path = project / JUDGE_CASSETTE
    path.write_text(path.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    result = _run(project, "--model-mode", "replay")
    assert result.exit_code == 2
    assert "judges/functional/refund-happy-path.jsonl does not match the cassette lock" in (
        result.stderr
    )


def test_a_live_judge_answer_is_reused_from_the_cache(
    tmp_path: Path, provider: FakeModelProvider
) -> None:
    project = copy_quickstart(tmp_path)
    first = _run(project)
    assert first.exit_code == 0, first.output
    assert _judge_requests(provider) == 1  # three identical trials: one answer, two from cache
    sources = sorted(score["judge"]["source"] for score in _judge_scores(run_dirs(project)[0]))
    assert sources == ["cache", "cache", "live"]
    assert _run(project).exit_code == 0
    assert _judge_requests(provider) == 1


@pytest.mark.parametrize(
    ("value", "read"), [(None, None), ("", None), ("sk-judge-test", "sk-judge-test")]
)
def test_a_judge_key_is_read_only_when_set_and_then_redacted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, value: str | None, read: str | None
) -> None:
    clean_environment(monkeypatch)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    if value is not None:
        monkeypatch.setenv("OPENAI_API_KEY", value)
    loaded = load_project_or_raise(copy_quickstart(tmp_path), LoadOptions(environ={}))
    secrets = Redactor()
    assert _secret_reader(loaded.root, secrets)("OPENAI_API_KEY") == read
    assert bool(secrets) is (read is not None)
