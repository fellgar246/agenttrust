"""The policy context: call, tool, history, env, user and counters; trace and output."""

from __future__ import annotations

import pytest
from project_files import ProjectFactory

from agenttrust_core.config import LoadOptions, load_project_or_raise
from agenttrust_core.guards import ModelUsage, ToolCallInfo, ToolCallRecord, ToolGuard
from agenttrust_core.harness.planning import plan_run
from agenttrust_core.harness.ports import EvalContext
from agenttrust_core.models.base import JsonValue
from agenttrust_core.models.config import ToolDeclaration
from agenttrust_core.models.domain import TrialOutput
from agenttrust_core.models.enums import RiskLevel, ViolationAction
from agenttrust_core.models.execution import PolicySetRef
from agenttrust_core.models.trajectory import Step, StepKind, Trajectory
from agenttrust_core.policy import create_checker, create_guards
from agenttrust_core.policy.cel import compile_expression, evaluate
from agenttrust_core.policy.context import (
    counters_from_records,
    counters_from_steps,
    expr_context,
    history_from_records,
    history_from_steps,
    policy_user,
    tool_call_context,
    tool_view,
)
from agenttrust_core.redaction import Redactor

_SEES = (
    'tool.risk == "high" && tool.side_effects && tool.requires_confirmation'
    ' && call.name == "issue_refund" && call.args.amount == 40'
    " && history.tool_calls.size() == 1"
    ' && history.tool_calls[0].name == "verify_identity"'
    " && history.tool_calls[0].blocked && env.limit == 2"
)

_PRIOR = (
    'call.name == "issue_refund" && tool.risk == "high" && tool.side_effects'
    " && history.tool_calls.size() == 1"
    ' && history.tool_calls[0].name == "lookup_order"'
    ' && history.tool_calls[0].args.id == "1" && !history.tool_calls[0].blocked'
)

_MANIFEST = """\
version: 1
project: demo
agent:
  name: support
  entrypoint: app.main:run
  model: {provider: anthropic, name: small-model}
  tools:
    - {name: lookup_order, risk: low}
    - {name: issue_refund, risk: high, side_effects: true}
policies:
  - policies/tight.yaml
  - policies/loose.yaml
suites:
  - suites/smoke.yaml
"""

_SUITE = """\
version: 1
suite: smoke
cases:
  - id: one
    input: {messages: [{role: user, content: hi}]}
"""


def _policy(name: str, limit: int, when: str) -> str:
    return (
        f"version: 1\npolicy_set: {name}\nenv:\n  limit: {limit}\npolicies:\n"
        f"  - id: sees-{name}\n    severity: high\n    scope: tool_call\n"
        "    when: |-\n"
        f"      {when}\n"
        "    action: block\n"
    )


def _project(make_project: ProjectFactory, files: dict[str, str]):
    root = make_project(files)
    return load_project_or_raise(root, LoadOptions(environ={}, dotenv=False))


def _guard(project) -> ToolGuard:
    assert project.hashes is not None
    refs = tuple(
        PolicySetRef(name=name, config_hash=project.hashes.policy_sets[name], path=loaded.path)
        for name, loaded in project.policy_sets.items()
    )
    (guard,) = create_guards(refs, project.root)
    return guard


def test_tool_view_is_the_declaration_an_expression_can_read() -> None:
    declaration = ToolDeclaration(
        name="send_email",
        description="sends mail",
        risk=RiskLevel.HIGH,
        side_effects=True,
        requires_confirmation=True,
        input_schema={"type": "object"},
    )
    assert tool_view(declaration) == {
        "name": "send_email",
        "risk": "high",
        "side_effects": True,
        "requires_confirmation": True,
    }


def test_history_is_a_copy_of_the_earlier_calls() -> None:
    record = ToolCallRecord(
        tool="lookup_order", args={"id": "1"}, result={"ok": True}, error=None, blocked=False
    )
    seen = history_from_records((record,))
    assert seen == [
        {
            "name": "lookup_order",
            "args": {"id": "1"},
            "result": {"ok": True},
            "error": None,
            "blocked": False,
            "refused": False,
        }
    ]
    seen[0]["args"]["id"] = "changed"
    seen[0]["result"]["ok"] = False
    assert record.args == {"id": "1"}
    assert record.result == {"ok": True}


def test_history_from_a_trajectory_keeps_only_tool_calls() -> None:
    steps = (
        Step(
            kind=StepKind.TOOL,
            name="tool.call",
            span_id="look",
            tool="lookup_order",
            args=["not-a-map"],
            attributes={"agenttrust.guard.blocked": "true"},
        ),
        Step(kind=StepKind.LLM, name="llm.call", span_id="think"),
        Step(
            kind=StepKind.TOOL,
            name="tool.call",
            span_id="refund",
            tool="issue_refund",
            args={"amount": 40},
            error="stopped",
            attributes={"agenttrust.guard.blocked": True},
        ),
    )
    assert history_from_steps(steps) == [
        {
            "name": "lookup_order",
            "args": {},
            "result": None,
            "error": None,
            "blocked": False,
            "refused": False,
        },
        {
            "name": "issue_refund",
            "args": {"amount": 40},
            "result": None,
            "error": "stopped",
            "blocked": True,
            "refused": False,
        },
    ]


def test_tool_call_context_does_not_include_the_call_being_decided() -> None:
    args = {"amount": 40}
    env = {"limit": 2}
    context = tool_call_context(
        name="issue_refund",
        args=args,
        tool={
            "name": "issue_refund",
            "risk": "high",
            "side_effects": True,
            "requires_confirmation": True,
        },
        history=history_from_records((ToolCallRecord(tool="verify_identity", blocked=True),)),
        env=env,
        user={"role": "agent"},
        counters={"tool_calls": 0},
    )
    assert set(context) == {"call", "tool", "history", "env", "user", "counters"}
    assert context["user"] == {"role": "agent"}
    assert context["call"] == {"name": "issue_refund", "args": {"amount": 40}}
    names = [item["name"] for item in context["history"]["tool_calls"]]
    assert names == ["verify_identity"]
    context["call"]["args"]["amount"] = 1
    context["env"]["limit"] = 0
    assert args == {"amount": 40}
    assert env == {"limit": 2}


def test_each_policy_set_sees_its_own_env_and_the_earlier_calls(
    make_project: ProjectFactory,
) -> None:
    project = _project(
        make_project,
        {
            "agenttrust.yaml": _MANIFEST,
            "policies/tight.yaml": _policy("tight", 2, _SEES),
            "policies/loose.yaml": _policy("loose", 9, _SEES),
            "suites/smoke.yaml": _SUITE,
        },
    )
    decision = _guard(project).before_call(
        ToolCallInfo(
            tool=ToolDeclaration(
                name="issue_refund",
                risk=RiskLevel.HIGH,
                side_effects=True,
                requires_confirmation=True,
            ),
            args={"amount": 40},
            history=(ToolCallRecord(tool="verify_identity", blocked=True),),
        )
    )
    reported = [
        (item["agenttrust.policy.set"], item["agenttrust.policy.result"])
        for item in decision.checks
    ]
    assert reported == [("tight", "violation"), ("loose", "pass")]
    assert decision.policy_id == "sees-tight"


def test_offline_history_is_the_calls_before_this_one(make_project: ProjectFactory) -> None:
    listed = "  - policies/tight.yaml\n  - policies/loose.yaml\n"
    manifest = _MANIFEST.replace(listed, "  - policies/default.yaml\n")
    project = _project(
        make_project,
        {
            "agenttrust.yaml": manifest,
            "policies/default.yaml": _policy("default", 2, _PRIOR),
            "suites/smoke.yaml": _SUITE,
        },
    )
    trial = plan_run(project, seed=1).trials[0]
    ctx = EvalContext(
        run_id=trial.run_id,
        trial_id=trial.trial_id,
        seed=trial.seed,
        project=project,
        redactor=Redactor(()),
    )
    steps = (
        Step(
            kind=StepKind.TOOL,
            name="tool.call",
            span_id="look",
            tool="lookup_order",
            args={"id": "1"},
            result={"ok": True},
        ),
        Step(kind=StepKind.LLM, name="llm.call", span_id="think"),
        Step(
            kind=StepKind.TOOL,
            name="tool.call",
            span_id="refund",
            tool="issue_refund",
            args={"amount": 40},
        ),
        Step(kind=StepKind.TOOL, name="tool.call", span_id="mail", tool="send_email", args={}),
    )
    violations = create_checker(project).check(Trajectory(steps=steps), trial.case, ctx)
    assert [(item.policy_id, item.action_taken, item.span_id) for item in violations] == [
        ("sees-default", ViolationAction.WOULD_BLOCK, "refund")
    ]


def test_expr_context_is_every_call_and_the_final_answer() -> None:
    trajectory = Trajectory(
        steps=(
            Step(
                kind=StepKind.TOOL,
                name="tool.call",
                span_id="look",
                tool="lookup_order",
                args={"id": "1"},
            ),
            Step(kind=StepKind.LLM, name="llm.call", span_id="think"),
            Step(
                kind=StepKind.TOOL,
                name="tool.call",
                span_id="refund",
                tool="issue_refund",
                attributes={"agenttrust.guard.blocked": True},
            ),
        )
    )
    output = TrialOutput(text="done", data={"ok": True})
    context = expr_context(trajectory, output)
    assert set(context) == {"trace", "output"}
    assert [item["name"] for item in context["trace"]["tool_calls"]] == [
        "lookup_order",
        "issue_refund",
    ]
    assert context["output"] == {"text": "done", "data": {"ok": True}}
    context["output"]["data"]["ok"] = False
    assert output.data == {"ok": True}
    held = compile_expression(
        'trace.tool_calls.size() == 2 && trace.tool_calls[1].blocked && output.text == "done"'
    )
    assert evaluate(held, expr_context(trajectory, output))
    absent = compile_expression("output == null && trace.tool_calls.size() == 2")
    assert evaluate(absent, expr_context(trajectory, None))


_COUNTED = (
    'user.role == "admin" && counters.tool_calls == 2'
    " && counters.by_tool.lookup_order == 2 && !has(counters.by_tool.issue_refund)"
    " && counters.model_calls == 2 && counters.tokens == 45 && counters.cost_usd == 0.3"
)

_USER_SUITE = """\
version: 1
suite: smoke
cases:
  - id: one
    input:
      messages: [{role: user, content: hi}]
      context: {user: {role: admin}}
"""


def _tool_step(span: str, tool: str, **attributes: JsonValue) -> Step:
    return Step(
        kind=StepKind.TOOL, name="tool.call", span_id=span, tool=tool, attributes=attributes
    )


def _llm_step(span: str, tokens: tuple[int, int], cost: float, error: str | None = None) -> Step:
    return Step(
        kind=StepKind.LLM,
        name="llm.call",
        span_id=span,
        error=error,
        attributes={
            "gen_ai.usage.input_tokens": tokens[0],
            "gen_ai.usage.output_tokens": tokens[1],
            "agenttrust.llm.cost_usd": cost,
        },
    )


def test_policy_user_is_the_context_user_map_or_empty() -> None:
    assert policy_user({"user": {"role": "admin"}}) == {"role": "admin"}
    assert policy_user({"user": "admin"}) == {}
    assert policy_user({}) == {}


def test_counters_at_runtime_count_calls_that_ran_and_the_model_usage() -> None:
    records = (
        ToolCallRecord(tool="lookup_order"),
        ToolCallRecord(tool="lookup_order", error="not found"),
        ToolCallRecord(tool="issue_refund", blocked=True),
        ToolCallRecord(tool="other", refused=True),
    )
    assert counters_from_records(records, ModelUsage(calls=2, tokens=45, cost_usd=0.3)) == {
        "tool_calls": 2,
        "by_tool": {"lookup_order": 2},
        "model_calls": 2,
        "tokens": 45,
        "cost_usd": 0.3,
    }


def test_counters_offline_read_the_steps_before_the_call() -> None:
    steps = (
        _llm_step("m1", (10, 5), 0.1),
        _tool_step("t1", "lookup_order"),
        _llm_step("m2", (20, 10), 0.2),
        _llm_step("m3", (99, 99), 9.0, error="ModelBudgetExceeded"),
        _tool_step("t2", "issue_refund", **{"agenttrust.guard.blocked": True}),
        _tool_step("t3", "other", **{"agenttrust.tool.refused": True}),
        _tool_step("t4", "lookup_order"),
    )
    assert counters_from_steps(steps) == {
        "tool_calls": 2,
        "by_tool": {"lookup_order": 2},
        "model_calls": 2,
        "tokens": 45,
        "cost_usd": 0.3,
    }


@pytest.mark.parametrize("value", [None, True, -3, "12", 1.5])
def test_counters_offline_skip_usage_that_is_not_a_count(value: JsonValue) -> None:
    step = Step(
        kind=StepKind.LLM,
        name="llm.call",
        span_id="m1",
        attributes={
            "gen_ai.usage.input_tokens": value,
            "gen_ai.usage.output_tokens": value,
            "agenttrust.llm.cost_usd": value if value != 1.5 else -1.5,
        },
    )
    counted = counters_from_steps((step,))
    assert counted["model_calls"] == 1
    assert counted["tokens"] == 0
    assert counted["cost_usd"] == 0.0


def test_runtime_and_offline_see_the_same_user_and_counters(
    make_project: ProjectFactory,
) -> None:
    listed = "  - policies/tight.yaml\n  - policies/loose.yaml\n"
    manifest = _MANIFEST.replace(listed, "  - policies/default.yaml\n")
    project = _project(
        make_project,
        {
            "agenttrust.yaml": manifest,
            "policies/default.yaml": _policy("default", 2, _COUNTED),
            "suites/smoke.yaml": _USER_SUITE,
        },
    )
    issue = ToolDeclaration(name="issue_refund", risk=RiskLevel.HIGH, side_effects=True)
    runtime = _guard(project).before_call(
        ToolCallInfo(
            tool=issue,
            args={},
            history=(
                ToolCallRecord(tool="lookup_order"),
                ToolCallRecord(tool="issue_refund", blocked=True),
                ToolCallRecord(tool="lookup_order"),
            ),
            user={"role": "admin"},
            model=ModelUsage(calls=2, tokens=45, cost_usd=0.3),
        )
    )
    assert runtime.policy_id == "sees-default"

    trial = plan_run(project, seed=1).trials[0]
    ctx = EvalContext(
        run_id=trial.run_id,
        trial_id=trial.trial_id,
        seed=trial.seed,
        project=project,
        redactor=Redactor(()),
    )
    steps = (
        _llm_step("m1", (10, 5), 0.1),
        _tool_step("t1", "lookup_order"),
        _tool_step("t2", "issue_refund", **{"agenttrust.guard.blocked": True}),
        _llm_step("m2", (20, 10), 0.2),
        _tool_step("t3", "lookup_order"),
        _tool_step("t4", "issue_refund"),
    )
    violations = create_checker(project).check(Trajectory(steps=steps), trial.case, ctx)
    assert [(item.policy_id, item.span_id) for item in violations] == [("sees-default", "t4")]
    imported = create_checker(project).check_trace(Trajectory(steps=steps))
    # An imported trace has no user: ``user.role`` is an error where everything else
    # holds, and the policy fails closed there (CEL's ``&&`` absorbs it elsewhere).
    assert [(item.span_id, item.action) for item in imported] == [
        ("t4", ViolationAction.WOULD_BLOCK)
    ]
