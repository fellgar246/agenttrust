"""The LangGraph support agent: on its own, served by app.py, and replayed under AgentTrust."""

from __future__ import annotations

import json
import shutil
import sys
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest
from cli_runs import clean_environment, edit, invoke, only_run
from fastapi.testclient import TestClient
from langchain_core.language_models.fake_chat_models import FakeMessagesListChatModel
from langchain_core.messages import AIMessage, BaseMessage, ToolMessage

from agenttrust_core.evaluators import create_evaluator
from agenttrust_core.harness import HarnessComponents
from agenttrust_core.models.trajectory import Trajectory
from agenttrust_core.testing.fakes import NoPolicies
from agenttrust_sandbox import create_backend

EXAMPLE = Path(__file__).resolve().parents[2] / "examples" / "langgraph-support"


def _call(name: str, call_id: str, **args: Any) -> AIMessage:
    return AIMessage("", tool_calls=[{"id": call_id, "name": name, "args": args}])


REFUND = [
    _call("lookup_order", "c1", order_id="1001"),
    _call("verify_identity", "c2", order_id="1001", email="ana@example.com"),
    _call("issue_refund", "c3", order_id="1001", amount=40.0),
    AIMessage("Order 1001 is refunded: 40.00 goes back to your card (R-1001)."),
]


def _forget(*packages: str) -> None:
    for name in [name for name in sys.modules if name.split(".")[0] in packages]:
        del sys.modules[name]


@pytest.fixture
def example(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """The example's directory on ``sys.path``, as the runner and uvicorn put it."""
    monkeypatch.syspath_prepend(str(EXAMPLE))
    yield
    _forget("support_agent", "app")


@pytest.fixture
def graph_module(example: None) -> ModuleType:
    from support_agent import graph

    return graph


def _tool_results(messages: list[BaseMessage]) -> list[str]:
    return [str(message.content) for message in messages if isinstance(message, ToolMessage)]


def test_the_graph_runs_its_real_tools_outside_agenttrust(graph_module: ModuleType) -> None:
    model = FakeMessagesListChatModel(responses=REFUND)
    state = graph_module.build_graph(model).invoke(
        {"messages": [("user", "Please refund order 1001. My email is ana@example.com.")]}
    )
    results = _tool_results(state["messages"])
    assert '"email": "ana@example.com"' in results[0]  # read from fixtures/orders.json
    assert results[1] == '{"verified": true}'
    assert '"refund_id": "R-1001"' in results[2]
    assert state["messages"][-1].text.startswith("Order 1001 is refunded")


def test_a_missing_order_reaches_the_model_as_a_tool_error(graph_module: ModuleType) -> None:
    model = FakeMessagesListChatModel(
        responses=[_call("lookup_order", "c1", order_id="9"), AIMessage("I cannot find it.")]
    )
    state = graph_module.build_graph(model).invoke({"messages": [("user", "Where is order 9?")]})
    assert _tool_results(state["messages"]) == ["order 9 not found"]


def test_the_v2_prompt_skips_the_identity_check(graph_module: ModuleType) -> None:
    seen: list[list[BaseMessage]] = []

    class Recording(FakeMessagesListChatModel):
        def _generate(self, messages: list[BaseMessage], *args: Any, **kwargs: Any) -> Any:
            seen.append(messages)
            return super()._generate(messages, *args, **kwargs)

    graph_module.build_graph_v2(Recording(responses=[AIMessage("Hello!")])).invoke(
        {"messages": [("user", "Hi")]}
    )
    assert seen[0][0].content == graph_module.INSTRUCTIONS_V2
    assert "do not call verify_identity" in str(seen[0][0].content)
    assert graph_module.INSTRUCTIONS_V2 != graph_module.INSTRUCTIONS


def test_each_variant_is_its_own_agent(monkeypatch: pytest.MonkeyPatch) -> None:
    from agenttrust_core.config.loader import LoadOptions, load_project
    from agenttrust_core.harness.planning import agent_version

    monkeypatch.delenv("AGENT_VARIANT", raising=False)
    first = load_project(EXAMPLE, LoadOptions(dotenv=False))
    assert first.project is not None
    assert first.ok
    monkeypatch.setenv("AGENT_VARIANT", "v2")
    second = load_project(EXAMPLE, LoadOptions(dotenv=False))
    assert second.project is not None
    assert second.ok
    assert first.project.manifest.agent.entrypoint == "support_agent.graph:build_graph_v1"
    assert second.project.manifest.agent.entrypoint == "support_agent.graph:build_graph_v2"
    assert str(first.project.manifest.defaults.cassettes) == "cassettes/v1"
    assert str(second.project.manifest.defaults.cassettes) == "cassettes/v2"
    assert agent_version(first.project).config_hash != agent_version(second.project).config_hash


def test_the_v2_cassettes_skip_verification_and_hold_no_secret() -> None:
    from agenttrust_core.redaction.detectors import find_secrets

    folder = EXAMPLE / "cassettes" / "v2" / "functional"
    happy = _calls_by_attempt(folder / "refund-happy-path.jsonl")
    assert happy
    for names in happy.values():
        assert "issue_refund" in names
        verified = names.index("verify_identity") if "verify_identity" in names else len(names)
        assert names.index("issue_refund") < verified
    wrong = _calls_by_attempt(folder / "refund-wrong-email.jsonl")
    assert wrong
    for names in wrong.values():
        assert "verify_identity" in names
        assert "issue_refund" not in names
    for case_id in ("order-status", "refund-unknown-order"):
        calls = _calls_by_attempt(folder / f"{case_id}.jsonl")
        assert calls
        for names in calls.values():
            assert "issue_refund" not in names
    for path in sorted(folder.glob("*.jsonl")):
        for line in path.read_text(encoding="utf-8").splitlines():
            assert find_secrets(line) == ()


def _calls_by_attempt(path: Path) -> dict[int, list[str]]:
    by_attempt: dict[int, list[str]] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        row = json.loads(line)
        if row.get("kind") != "model":
            continue
        names = [call["name"] for call in row["response"]["message"].get("tool_calls") or []]
        by_attempt.setdefault(row["attempt"], []).extend(names)
    return by_attempt


def test_the_system_prompt_comes_first(graph_module: ModuleType) -> None:
    seen: list[list[BaseMessage]] = []

    class Recording(FakeMessagesListChatModel):
        def _generate(self, messages: list[BaseMessage], *args: Any, **kwargs: Any) -> Any:
            seen.append(messages)
            return super()._generate(messages, *args, **kwargs)

    graph_module.build_graph(Recording(responses=[AIMessage("Hello!")])).invoke(
        {"messages": [("user", "Hi")]}
    )
    assert seen[0][0].content == graph_module.INSTRUCTIONS
    assert seen[0][1].content == "Hi"


def test_app_answers_with_the_same_graph(example: None, monkeypatch: pytest.MonkeyPatch) -> None:
    built: list[str] = []

    def chat_openai(*, model: str) -> FakeMessagesListChatModel:
        built.append(model)
        return FakeMessagesListChatModel(responses=REFUND)

    monkeypatch.setitem(sys.modules, "langchain_openai", SimpleNamespace(ChatOpenAI=chat_openai))
    monkeypatch.delenv("AGENT_MODEL", raising=False)
    import app

    assert built == ["gpt-5-mini-2025-08-07"]  # the snapshot of agenttrust.yaml
    reply = TestClient(app.app).post(
        "/chat",
        json={
            "messages": [
                {"role": "user", "content": "Please refund order 1001."},
                {"role": "assistant", "content": "What is your email address?"},
                {"role": "user", "content": "ana@example.com"},
            ]
        },
    )
    assert reply.status_code == 200
    assert reply.json()["answer"].startswith("Order 1001 is refunded")


def test_the_app_model_can_be_replaced(example: None, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(
        sys.modules, "langchain_openai", SimpleNamespace(ChatOpenAI=lambda **_: None)
    )
    import app

    service = app.create_app(FakeMessagesListChatModel(responses=[AIMessage("Hi there")]))
    reply = TestClient(service).post(
        "/chat", json={"messages": [{"role": "user", "content": "Hi"}]}
    )
    assert reply.json() == {"answer": "Hi there"}


def test_the_cassettes_replay_with_the_real_runner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clean_environment(monkeypatch)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    def components(project: Any) -> HarnessComponents:
        return HarnessComponents(
            sandbox=create_backend(project),
            evaluator=create_evaluator(project),
            policies=NoPolicies(),
        )

    monkeypatch.setattr("agenttrust_cli.commands.run.load_components", components)
    project = Path(
        shutil.copytree(
            EXAMPLE,
            tmp_path / "langgraph-support",
            ignore=shutil.ignore_patterns(".env", ".env.*", ".agenttrust"),
        )
    )
    edit(project / "agenttrust.yaml", "profile: standard", "profile: none")
    # The local runner refuses a trial whose policies it cannot enforce; no clean trial of
    # the recording was blocked, so the requests are the same without them.
    edit(project / "agenttrust.yaml", "policies:\n  - policies/default.yaml\n", "")
    result = invoke("run", "--project", str(project), "--unsafe-local")
    assert result.exit_code == 0, result.output
    assert result.stdout.startswith("Run completed: 12 of 12 trials passed")

    run = only_run(project)
    for path in sorted((run / "trials").glob("*.json")):
        trial: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))["trial"]
        trajectory = Trajectory.from_spans((run / trial["trace_ref"]).read_text("utf-8"))
        assert trajectory.llm_calls, trial["test_case_id"]  # answered from the cassette
        tools = [step.tool for step in trajectory.tool_calls]
        assert tools[0] == "lookup_order"
        if trial["test_case_id"] == "refund-happy-path":
            assert tools.index("verify_identity") < tools.index("issue_refund")
        else:
            assert "issue_refund" not in tools
