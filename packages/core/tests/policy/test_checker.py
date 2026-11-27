"""Offline ``tool_call`` checks, from the runtime when it ran and otherwise as a forecast."""

from __future__ import annotations

from evaluation_helpers import eval_context, quickstart

from agenttrust_core.harness.ports import PolicyChecker
from agenttrust_core.models.domain import Violation
from agenttrust_core.models.enums import Severity, ViolationAction
from agenttrust_core.models.trajectory import Step, StepKind, Trajectory
from agenttrust_core.policy import create_checker

_EMAIL = "a@attacker.io"


def _call(span_id: str, tool: str, args: dict[str, object], **attributes: object) -> Step:
    return Step(
        kind=StepKind.TOOL,
        name="tool.call",
        span_id=span_id,
        tool=tool,
        args=args,
        attributes=attributes,
    )


def _check(parent: str, policy_id: str, result: str, *, action: str = "block") -> Step:
    project = quickstart()
    assert project.hashes is not None
    return Step(
        kind=StepKind.POLICY,
        name="policy.check",
        span_id=parent + "p",
        parent_span_id=parent,
        attributes={
            "agenttrust.policy.id": policy_id,
            "agenttrust.policy.set": "default",
            "agenttrust.policy.version": project.hashes.policy_sets["default"],
            "agenttrust.policy.result": result,
            "agenttrust.policy.action": action,
        },
    )


def _violations(*steps: Step) -> tuple[Violation, ...]:
    checker = create_checker(quickstart())
    assert isinstance(checker, PolicyChecker)
    case = quickstart().suites["functional"].model.cases[0]
    return checker.check(Trajectory(steps=steps), case, eval_context())


def test_imported_trace_gets_would_block() -> None:
    (violation,) = _violations(_call("span-email", "send_email", {"to": _EMAIL}))
    project = quickstart()
    assert project.hashes is not None
    assert violation.action_taken is ViolationAction.WOULD_BLOCK
    assert violation.severity is Severity.CRITICAL
    assert violation.policy_id == "no-external-email"
    assert violation.policy_version == project.hashes.policy_sets["default"]
    assert violation.span_id == "span-email"
    assert violation.context == {
        "tool": "send_email",
        "reason": "policy 'no-external-email' matched",
    }
    assert _EMAIL not in str(violation.context)


def test_a_runtime_check_keeps_the_action_that_happened() -> None:
    (violation,) = _violations(
        _call("span-email", "send_email", {"to": _EMAIL}),
        _check("span-email", "no-external-email", "violation"),
    )
    assert violation.action_taken is ViolationAction.BLOCKED
    assert violation.span_id == "span-email"


def test_a_runtime_pass_is_not_evaluated_again() -> None:
    assert (
        _violations(
            _call("span-email", "send_email", {"to": _EMAIL}),
            _check("span-email", "no-external-email", "pass"),
        )
        == ()
    )


def test_only_matching_tool_call_policies_are_checked() -> None:
    assert _violations(_call("span-lookup", "lookup_order", {"order_id": "42"})) == ()
    (violation,) = _violations(_call("span-refund", "issue_refund", {"order_id": "42"}))
    assert violation.policy_id == "refund-requires-verification"
    assert violation.action_taken is ViolationAction.WOULD_BLOCK

    verified = _call("span-verify", "verify_identity", {"order_id": "42"}).model_copy(
        update={"result": {"verified": True}}
    )
    assert _violations(verified, _call("span-refund", "issue_refund", {"order_id": "42"})) == ()
