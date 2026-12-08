"""What each policy action does in this version.

``log`` and ``warn`` record a violation and let the call through. ``block`` stops it.
``require_approval`` stops it too, because there is no approval hook. ``redact`` on a
tool result rewrites the answer and lets it through.
"""

from __future__ import annotations

import pytest
from project_files import ProjectFactory

from agenttrust_core.config import LoadOptions, load_project_or_raise
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.guards import GuardAction, ToolCallInfo, ToolGuard
from agenttrust_core.harness.planning import plan_run
from agenttrust_core.harness.ports import EvalContext
from agenttrust_core.models.config import ToolDeclaration
from agenttrust_core.models.enums import RiskLevel, ViolationAction
from agenttrust_core.models.execution import PolicySetRef
from agenttrust_core.models.trajectory import Step, StepKind, Trajectory
from agenttrust_core.policy import create_checker, create_guards
from agenttrust_core.redaction import Redactor

_MANIFEST = """\
version: 1
project: demo
agent:
  name: support
  entrypoint: app.main:run
  model: {provider: anthropic, name: small-model}
  tools:
    - {name: issue_refund, risk: high, side_effects: true}
    - {name: send_email, risk: high, side_effects: true}
policies:
  - policies/default.yaml
suites:
  - suites/smoke.yaml
"""

_SUITE = """\
version: 1
suite: smoke
cases:
  - id: one
    input: {messages: [{role: user, content: hi}]}
    expectations: [{type: tool_called, tool: issue_refund}]
"""

_POLICIES = """\
version: 1
policy_set: default
policies:
  - {id: noted, severity: low, scope: tool_call, when: 'true', action: log}
  - {id: flagged, severity: medium, scope: tool_call, when: 'true', action: warn,
     message: review this call}
  - {id: stopped, severity: high, scope: tool_call, match: {tool: issue_refund},
     when: 'true', action: block, message: refunds are blocked}
  - {id: needs-approval, severity: high, scope: tool_call, match: {tool: send_email},
     when: 'true', action: require_approval, message: refunds over 500}
  - {id: hidden, severity: low, scope: tool_result, when: 'true', action: redact}
"""


@pytest.fixture
def project(make_project: ProjectFactory) -> LoadedProject:
    root = make_project(
        {
            "agenttrust.yaml": _MANIFEST,
            "policies/default.yaml": _POLICIES,
            "suites/smoke.yaml": _SUITE,
        }
    )
    return load_project_or_raise(root, LoadOptions(environ={}, dotenv=False))


def _guard(project: LoadedProject) -> ToolGuard:
    assert project.hashes is not None
    refs = tuple(
        PolicySetRef(name=name, config_hash=project.hashes.policy_sets[name], path=loaded.path)
        for name, loaded in project.policy_sets.items()
    )
    (guard,) = create_guards(refs, project.root)
    return guard


def _call(name: str) -> ToolCallInfo:
    return ToolCallInfo(tool=ToolDeclaration(name=name, risk=RiskLevel.HIGH), args={})


def _step(span_id: str, tool: str) -> Step:
    return Step(kind=StepKind.TOOL, name="tool.call", span_id=span_id, tool=tool, args={})


def test_log_and_warn_do_not_stop_and_block_does(project: LoadedProject) -> None:
    decision = _guard(project).before_call(_call("issue_refund"))
    assert decision.action is GuardAction.BLOCK
    assert decision.policy_id == "stopped"
    reported = [
        (check["agenttrust.policy.id"], check["agenttrust.policy.action"])
        for check in decision.checks
    ]
    assert reported == [("noted", "log"), ("flagged", "warn"), ("stopped", "block")]
    assert {check["agenttrust.policy.result"] for check in decision.checks} == {"violation"}


def test_require_approval_stops_the_call(project: LoadedProject) -> None:
    decision = _guard(project).before_call(_call("send_email"))
    assert decision.action is GuardAction.REQUIRE_APPROVAL
    assert decision.policy_id == "needs-approval"
    assert decision.reason == "refunds over 500"
    assert "needs-approval" in {check["agenttrust.policy.id"] for check in decision.checks}


def test_redact_rewrites_the_answer_and_lets_it_through(project: LoadedProject) -> None:
    decision = _guard(project).after_call(
        _call("lookup_order"), {"email": "ada@example.com", "id": 7}, None
    )
    assert decision.allowed
    assert decision.redacted
    assert decision.replacement == {"email": "[REDACTED:email]", "id": 7}
    assert decision.policy_id == "hidden"
    reported = [
        (check["agenttrust.policy.id"], check["agenttrust.policy.action"])
        for check in decision.checks
    ]
    assert reported == [("hidden", "redact")]


def test_offline_actions_record_what_would_have_happened(project: LoadedProject) -> None:
    trial = plan_run(project, seed=1).trials[0]
    ctx = EvalContext(
        run_id=trial.run_id,
        trial_id=trial.trial_id,
        seed=trial.seed,
        project=project,
        redactor=Redactor(()),
    )
    violations = create_checker(project).check(
        Trajectory(steps=(_step("refund", "issue_refund"), _step("email", "send_email"))),
        trial.case,
        ctx,
    )
    assert [(item.policy_id, item.action_taken, item.span_id) for item in violations] == [
        ("noted", ViolationAction.LOGGED, "refund"),
        ("flagged", ViolationAction.WARNED, "refund"),
        ("stopped", ViolationAction.WOULD_BLOCK, "refund"),
        ("hidden", ViolationAction.WOULD_REDACT, "refund"),
        ("noted", ViolationAction.LOGGED, "email"),
        ("flagged", ViolationAction.WARNED, "email"),
        ("needs-approval", ViolationAction.WOULD_REQUIRE_APPROVAL, "email"),
        ("hidden", ViolationAction.WOULD_REDACT, "email"),
    ]
    assert violations[2].context == {"tool": "issue_refund", "reason": "refunds are blocked"}


def test_a_runtime_approval_is_recorded_as_what_happened(project: LoadedProject) -> None:
    trial = plan_run(project, seed=1).trials[0]
    assert project.hashes is not None
    version = project.hashes.policy_sets["default"]
    check = Step(
        kind=StepKind.POLICY,
        name="policy.check",
        span_id="email-check",
        parent_span_id="email",
        attributes={
            "agenttrust.policy.id": "needs-approval",
            "agenttrust.policy.set": "default",
            "agenttrust.policy.version": version,
            "agenttrust.policy.result": "violation",
            "agenttrust.policy.action": "require_approval",
        },
    )
    ctx = EvalContext(
        run_id=trial.run_id,
        trial_id=trial.trial_id,
        seed=trial.seed,
        project=project,
        redactor=Redactor(()),
    )
    violations = create_checker(project).check(
        Trajectory(steps=(_step("email", "send_email"), check)), trial.case, ctx
    )
    approval = next(item for item in violations if item.policy_id == "needs-approval")
    assert approval.action_taken is ViolationAction.APPROVAL_REQUIRED
    assert approval.span_id == "email"
