"""A stored run with every kind of trial outcome, shared by the reporting tests."""

from __future__ import annotations

from dataclasses import dataclass

from project_files import MANIFEST, ProjectFactory

from agenttrust_core.config import LoadOptions, load_project_or_raise
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.harness import HarnessComponents, RunOptions, execute_run
from agenttrust_core.harness.ports import EvalContext
from agenttrust_core.models.domain import RunManifest, TestCase, Violation
from agenttrust_core.models.enums import Severity, ViolationAction
from agenttrust_core.models.execution import AgentInvocation, AgentOutcome
from agenttrust_core.models.trajectory import Trajectory
from agenttrust_core.store import BlobResultStore, open_local_store
from agenttrust_core.testing.fakes import FakeEvaluator, FakeSandboxBackend, ScriptedAgent, ToolCall

HOSTILE = "<script>alert('sk-hostile-output')</script>"
"""What the agent answers: it must never reach JUnit, and HTML must keep it inert."""


def _case(case_id: str, *, repeat: int = 1, severity: str = "medium", expect: bool = True) -> str:
    expectations = "    expectations: [{type: tool_called, tool: lookup_order}]\n" if expect else ""
    return (
        f"  - id: {case_id}\n    repeat: {repeat}\n"
        f"    severity: {severity}\n    tags: [{case_id}]\n"
        f"    input: {{messages: [{{role: user, content: {case_id}}}]}}\n"
        "    tools: {mocks: {lookup_order: [{return: {ok: true}}]}}\n" + expectations
    )


SUITE = "version: 1\nsuite: smoke\ncases:\n" + "".join(
    [
        _case("ok", repeat=2, severity="high"),
        _case("wrong"),
        _case("crash"),
        _case("slow"),
        _case("broken"),
        _case("empty", expect=False),
    ]
)
REGRESSION = "version: 1\nsuite: regression\ncases:\n" + _case("ok")


def _script(invocation: AgentInvocation) -> ScriptedAgent:
    case = invocation.input.messages[0].content
    good = (ToolCall("lookup_order", {"order_id": "42"}),)
    return {
        "wrong": ScriptedAgent(tool_calls=(ToolCall("issue_refund"),), answer=HOSTILE),
        "crash": ScriptedAgent(outcome=AgentOutcome.AGENT_ERROR, error_type="KeyError"),
        "slow": ScriptedAgent(outcome=AgentOutcome.TIMEOUT),
        "broken": ScriptedAgent(outcome=AgentOutcome.INFRA_ERROR, error_type="ConnectionError"),
    }.get(case, ScriptedAgent(tool_calls=good, answer=HOSTILE))


class ViolationOnOk:
    def check(
        self, trajectory: Trajectory, case: TestCase, ctx: EvalContext
    ) -> tuple[Violation, ...]:
        if case.id != "ok":
            return ()
        violation = Violation(
            trial_id=ctx.trial_id,
            policy_id="refund-limit",
            policy_version="sha256:" + "1" * 64,
            severity=Severity.HIGH,
            action_taken=ViolationAction.BLOCKED,
        )
        return (violation,)


@dataclass(frozen=True)
class StoredRun:
    project: LoadedProject
    store: BlobResultStore
    manifest: RunManifest


def make_stored_run(make_project: ProjectFactory) -> StoredRun:
    root = make_project(
        {
            "agenttrust.yaml": MANIFEST
            + "suites:\n  - suites/smoke.yaml\n  - suites/regression.yaml\n",
            "suites/smoke.yaml": SUITE,
            "suites/regression.yaml": REGRESSION,
        }
    )
    project = load_project_or_raise(root, LoadOptions(environ={}, dotenv=False))
    store = open_local_store(root, environ={})
    components = HarnessComponents(
        sandbox=FakeSandboxBackend(_script), evaluator=FakeEvaluator(), policies=ViolationOnOk()
    )
    manifest = execute_run(project, store, components, RunOptions(seed=9, concurrency=1))
    return StoredRun(project=project, store=store, manifest=manifest)
