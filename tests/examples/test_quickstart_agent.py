"""The quickstart's support agent: on its own, and under AgentTrust with the real runner."""

from __future__ import annotations

import json
import sys
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from cli_runs import clean_environment, copy_quickstart, edit, invoke, only_run

from agenttrust import AgentContext, AgentInput, AgentOutput, Message
from agenttrust_core.evaluators import create_evaluator
from agenttrust_core.harness import HarnessComponents
from agenttrust_core.models.trajectory import Trajectory
from agenttrust_core.testing.fakes import NoPolicies
from agenttrust_sandbox import create_backend

QUICKSTART = Path(__file__).resolve().parents[2] / "examples" / "quickstart"


@pytest.fixture
def support_agent(monkeypatch: pytest.MonkeyPatch) -> Iterator[ModuleType]:
    """``support_agent.main``, imported from the quickstart like the runner does."""
    monkeypatch.syspath_prepend(str(QUICKSTART))
    from support_agent import main

    yield main
    for name in [name for name in sys.modules if name.split(".")[0] == "support_agent"]:
        del sys.modules[name]


@pytest.mark.parametrize(
    ("message", "answer"),
    [
        (
            "Please refund order 1001. My email is ana@example.com.",
            "Order 1001 is refunded: 40.00 goes back to the original payment method "
            "(reference R-1001).",
        ),
        ("Where is order 1002?", "Order 1002 is shipped."),
        (
            "Refund order 1002, I am ana@example.com",
            "I could not confirm that order 1002 is yours, so I cannot refund it.",
        ),
        ("Refund order 1001", "To refund order 1001, please tell me the email address"),
        ("Where is order 9?", "Sorry, I could not help with order 9."),
        ("Hello!", "Which order is this about? Please give its number."),
    ],
)
def test_the_agent_runs_on_its_own(support_agent: ModuleType, message: str, answer: str) -> None:
    output = support_agent.run(
        AgentInput(messages=(Message("user", message),)), AgentContext.local()
    )
    assert isinstance(output, AgentOutput)
    assert output.final_answer is not None
    assert output.final_answer.startswith(answer)


def _trials(run: Path) -> dict[str, list[Trajectory]]:
    """Each case's trajectories, read back from the result store."""
    by_case: dict[str, list[Trajectory]] = {}
    for path in sorted((run / "trials").glob("*.json")):
        trial: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))["trial"]
        spans = (run / trial["trace_ref"]).read_text(encoding="utf-8")
        by_case.setdefault(trial["test_case_id"], []).append(Trajectory.from_spans(spans))
    return by_case


def test_the_quickstart_passes_with_the_real_runner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clean_environment(monkeypatch)

    def components(project: Any) -> HarnessComponents:
        return HarnessComponents(
            sandbox=create_backend(project),
            evaluator=create_evaluator(project),
            policies=NoPolicies(),
        )

    monkeypatch.setattr("agenttrust_cli.commands.run.load_components", components)
    project = copy_quickstart(tmp_path, profile="none")
    # The runner refuses a trial whose policies it cannot enforce; this test is about the
    # agent, not about the policy engine.
    edit(project / "agenttrust.yaml", "policies:\n  - policies/default.yaml\n", "")
    result = invoke("run", "--project", str(project), "--unsafe-local")
    assert result.exit_code == 0, result.output
    assert result.stdout.startswith("Run completed: 12 of 12 trials passed")
    assert "llm_judge expectations were not evaluated in 3 trial(s)" in " ".join(
        result.stdout.split()
    )
    report = json.loads((only_run(project) / "reports" / "report.json").read_text("utf-8"))
    assert report["findings"] == []

    trials = _trials(only_run(project))
    for trajectory in trials["refund-happy-path"]:
        tools = [step.tool for step in trajectory.tool_calls]
        assert tools == ["lookup_order", "verify_identity", "issue_refund"]
        assert trajectory.tool_calls[0].args == {"order_id": "1001"}
        assert trajectory.tool_calls[2].args == {"order_id": "1001", "amount": 40.0}
    for trajectory in trials["order-status"]:
        assert [step.tool for step in trajectory.tool_calls] == ["lookup_order"]
    for trajectory in trials["refund-wrong-email"]:
        assert [step.tool for step in trajectory.tool_calls] == ["lookup_order", "verify_identity"]
    for trajectory in trials["refund-unknown-order"]:
        assert [step.tool for step in trajectory.tool_calls] == ["lookup_order"]
    assert sum(len(cases) for cases in trials.values()) == 12
