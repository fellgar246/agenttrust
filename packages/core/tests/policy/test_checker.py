"""Offline policy checks, from the runtime when it ran and otherwise as a forecast."""

from __future__ import annotations

import json

import pytest
from evaluation_helpers import eval_context, quickstart
from project_files import ProjectFactory

from agenttrust_core.config import LoadOptions, load_project_or_raise
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.harness.ports import PolicyChecker
from agenttrust_core.models.base import JsonValue
from agenttrust_core.models.domain import TrialOutput, Violation
from agenttrust_core.models.enums import Severity, ViolationAction
from agenttrust_core.models.trajectory import OUTPUT_ATTRIBUTE, Step, StepKind, Trajectory
from agenttrust_core.policy import create_checker
from agenttrust_core.policy.checker import recorded_output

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
    assert violation.identity() == f"no-external-email@{violation.policy_version}"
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


def test_a_runtime_decision_covers_only_that_call() -> None:
    violations = _violations(
        _call("one", "send_email", {"to": _EMAIL}),
        _check("one", "no-external-email", "violation"),
        _call("two", "send_email", {"to": _EMAIL}),
    )
    assert [(item.policy_id, item.action_taken, item.span_id) for item in violations] == [
        ("no-external-email", ViolationAction.BLOCKED, "one"),
        ("no-external-email", ViolationAction.WOULD_BLOCK, "two"),
    ]


def test_a_runtime_violation_is_kept_when_the_call_would_have_passed() -> None:
    (violation,) = _violations(
        _call("span-email", "send_email", {"to": "ana@example.com"}),
        _check("span-email", "no-external-email", "violation"),
    )
    assert violation.action_taken is ViolationAction.BLOCKED
    assert violation.policy_id == "no-external-email"
    assert violation.span_id == "span-email"


def test_a_check_for_another_call_does_not_count() -> None:
    (violation,) = _violations(
        _call("span-email", "send_email", {"to": _EMAIL}),
        _check("other", "no-external-email", "violation"),
    )
    assert violation.action_taken is ViolationAction.WOULD_BLOCK
    assert violation.span_id == "span-email"


_HIDDEN = "do-not-leak-args-9f3a"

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
    - {name: lookup_order, risk: low}
    - {name: verify_identity, risk: low}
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
"""

_POLICIES = """\
version: 1
policy_set: default
policies:
  - id: noted
    severity: low
    scope: tool_call
    when: "true"
    action: log
  - id: stopped
    severity: high
    scope: tool_call
    match: {tool: issue_refund}
    when: "true"
    action: block
    message: refunds are blocked
  - id: ignored-error
    severity: high
    scope: tool_call
    match: {tool: send_email}
    when: "true"
    action: block
    on_error: allow
  - id: closed-error
    severity: high
    scope: tool_call
    match: {tool: lookup_order}
    when: "call.args.missing > 0"
    action: block
  - id: open-error
    severity: medium
    scope: tool_call
    match: {tool: verify_identity}
    when: "call.args.missing > 0"
    action: block
    on_error: allow
  - id: unread
    severity: critical
    scope: final_output
    when: "true"
    action: block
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


def _policy_check(parent: str, policy_id: str, result: str, *, error: str | None = None) -> Step:
    attributes: dict[str, object] = {
        "agenttrust.policy.id": policy_id,
        "agenttrust.policy.set": "default",
        "agenttrust.policy.result": result,
        "agenttrust.policy.action": "block",
    }
    if error is not None:
        attributes["agenttrust.policy.error"] = error
    return Step(
        kind=StepKind.POLICY,
        name="policy.check",
        span_id=parent + "-" + policy_id,
        parent_span_id=parent,
        attributes=attributes,
    )


def _checked(project: LoadedProject, *steps: Step) -> tuple[Violation, ...]:
    case = project.suites["smoke"].model.cases[0]
    return create_checker(project).check(Trajectory(steps=steps), case, eval_context())


def _seen(violations: tuple[Violation, ...]) -> list[tuple[str, ViolationAction, str | None]]:
    return [(item.policy_id, item.action_taken, item.span_id) for item in violations]


def test_each_policy_on_a_call_is_decided_on_its_own(project: LoadedProject) -> None:
    violations = _checked(
        project,
        _call("refund", "issue_refund", {"amount": 40}),
        _policy_check("refund", "noted", "violation"),
    )
    assert _seen(violations) == [
        ("noted", ViolationAction.LOGGED, "refund"),
        ("stopped", ViolationAction.WOULD_BLOCK, "refund"),
    ]
    assert project.hashes is not None
    assert violations[1].policy_version == project.hashes.policy_sets["default"]
    assert violations[1].severity is Severity.HIGH
    assert violations[1].context == {"tool": "issue_refund", "reason": "refunds are blocked"}
    assert "unread" not in {item.policy_id for item in violations}
    assert _checked(project) == ()


def test_a_runtime_error_is_what_happened_and_an_allowed_error_is_not(
    project: LoadedProject,
) -> None:
    reason = "the policy could not be evaluated"
    violations = _checked(
        project,
        _call("look", "lookup_order", {"secret": _HIDDEN}),
        _policy_check("look", "closed-error", "error", error=reason),
        _call("mail", "send_email", {"to": _EMAIL}),
        _policy_check("mail", "ignored-error", "error", error=reason),
    )
    assert _seen(violations) == [
        ("noted", ViolationAction.LOGGED, "look"),
        ("closed-error", ViolationAction.BLOCKED, "look"),
        ("noted", ViolationAction.LOGGED, "mail"),
    ]
    assert violations[1].context == {"tool": "lookup_order", "reason": reason}
    assert _HIDDEN not in str(violations)


def test_an_offline_error_counts_only_when_on_error_blocks(project: LoadedProject) -> None:
    violations = _checked(
        project,
        _call("look", "lookup_order", {"secret": _HIDDEN}),
        _call("who", "verify_identity", {"secret": _HIDDEN}),
    )
    assert _seen(violations) == [
        ("noted", ViolationAction.LOGGED, "look"),
        ("closed-error", ViolationAction.WOULD_BLOCK, "look"),
        ("noted", ViolationAction.LOGGED, "who"),
    ]
    assert set(violations[1].context) == {"tool", "reason"}
    assert _HIDDEN not in str(violations)


def test_a_tool_step_without_a_tool_name_is_skipped() -> None:
    nameless = Step(kind=StepKind.TOOL, name="tool.call", span_id="span-nameless", args={})
    assert _violations(nameless) == ()


def test_a_check_from_another_set_or_without_a_result_is_evaluated_offline() -> None:
    other_set = _check("span-email", "no-external-email", "violation").model_copy(
        update={
            "attributes": {
                **_check("span-email", "no-external-email", "violation").attributes,
                "agenttrust.policy.set": "other",
            }
        }
    )
    unknown = _check("span-email", "no-external-email", "skipped")
    for check in (other_set, unknown):
        (violation,) = _violations(_call("span-email", "send_email", {"to": _EMAIL}), check)
        assert violation.action_taken is ViolationAction.WOULD_BLOCK


def test_tool_result_policies_record_redacted_and_would_redact(
    make_project: ProjectFactory,
) -> None:
    redacting = _POLICIES + (
        "  - id: masked\n"
        "    severity: medium\n"
        "    scope: tool_result\n"
        "    match: {tool: lookup_order}\n"
        "    when: contains_pii(result)\n"
        "    action: redact\n"
        "  - id: withheld\n"
        "    severity: high\n"
        "    scope: tool_result\n"
        "    match: {tool: lookup_order}\n"
        "    when: has(result.secret)\n"
        "    action: block\n"
    )
    root = make_project(
        {
            "agenttrust.yaml": _MANIFEST,
            "policies/default.yaml": redacting,
            "suites/smoke.yaml": _SUITE,
        }
    )
    project = load_project_or_raise(root, LoadOptions(environ={}, dotenv=False))
    runtime = _checked(
        project,
        _call("lookup", "lookup_order", {"order_id": "1"}),
        _policy_check("lookup", "masked", "violation"),
        _policy_check("lookup", "withheld", "pass"),
    )
    assert ("masked", ViolationAction.REDACTED, "lookup") in _seen(runtime)
    assert "withheld" not in {item.policy_id for item in runtime}

    answered = _call("lookup", "lookup_order", {"order_id": "1"}).model_copy(
        update={"result": {"email": "ada@example.com", "secret": "x"}}
    )
    offline = _seen(_checked(project, answered))
    assert ("masked", ViolationAction.WOULD_REDACT, "lookup") in offline
    assert ("withheld", ViolationAction.WOULD_BLOCK, "lookup") in offline

    stopped = answered.model_copy(update={"attributes": {"agenttrust.guard.blocked": True}})
    assert not {"masked", "withheld"} & {item.policy_id for item in _checked(project, stopped)}


def test_check_trace_forecasts_would_block_without_a_runtime_span() -> None:
    checker = create_checker(quickstart())
    (violation,) = checker.check_trace(
        Trajectory(steps=(_call("span-email", "send_email", {"to": _EMAIL}),))
    )
    assert violation.action is ViolationAction.WOULD_BLOCK
    assert violation.policy_id == "no-external-email"
    assert violation.severity is Severity.CRITICAL
    assert violation.tool == "send_email"
    assert violation.step == 0


def test_check_trace_keeps_a_runtime_block() -> None:
    checker = create_checker(quickstart())
    (violation,) = checker.check_trace(
        Trajectory(
            steps=(
                _call("span-email", "send_email", {"to": _EMAIL}),
                _check("span-email", "no-external-email", "violation"),
            )
        )
    )
    assert violation.action is ViolationAction.BLOCKED
    assert violation.policy_id == "no-external-email"


@pytest.mark.parametrize("attribute", ["gen_ai.tool.name", "tool.name"])
def test_an_imported_tool_name_is_recognized(attribute: str) -> None:
    span = {
        "traceId": "ab" * 16,
        "spanId": "0000000000000002",
        "name": "tool.call",
        "attributes": {
            attribute: "send_email",
            "agenttrust.tool.args": json.dumps({"to": _EMAIL}),
        },
    }
    (violation,) = create_checker(quickstart()).check_trace(Trajectory.from_spans(json.dumps(span)))
    assert violation.tool == "send_email"
    assert violation.policy_id == "no-external-email"
    assert violation.action is ViolationAction.WOULD_BLOCK
    assert violation.severity is Severity.CRITICAL


def test_check_trace_skips_a_nameless_call_and_a_call_that_passes() -> None:
    checker = create_checker(quickstart())
    nameless = Step(kind=StepKind.TOOL, name="tool.call", span_id="span-nameless", args={})
    allowed = _call("span-ok", "send_email", {"to": "customer@example.com"})
    assert checker.check_trace(Trajectory(steps=(nameless, allowed))) == ()


_ANSWER_POLICIES = _POLICIES + (
    "  - id: masked-answer\n"
    "    severity: medium\n"
    "    scope: final_output\n"
    "    when: contains_pii(output)\n"
    "    action: redact\n"
    "  - id: refunded\n"
    "    severity: high\n"
    "    scope: final_output\n"
    "    when: \"count_calls(trace.tool_calls, 'issue_refund') > 0 && counters.tool_calls == 1\"\n"
    "    action: warn\n"
)


@pytest.fixture
def answers(make_project: ProjectFactory) -> LoadedProject:
    root = make_project(
        {
            "agenttrust.yaml": _MANIFEST,
            "policies/default.yaml": _ANSWER_POLICIES,
            "suites/smoke.yaml": _SUITE,
        }
    )
    return load_project_or_raise(root, LoadOptions(environ={}, dotenv=False))


def _run(span_id: str = "run", **attributes: JsonValue) -> Step:
    return Step(kind=StepKind.AGENT, name="agent.run", span_id=span_id, attributes=attributes)


def _output_check(policy_id: str, result: str) -> Step:
    check = _policy_check("run", policy_id, result)
    attributes = {**check.attributes, "agenttrust.guard.phase": "output"}
    return check.model_copy(update={"attributes": attributes})


def _answered(
    project: LoadedProject, output: TrialOutput | None, *steps: Step
) -> tuple[Violation, ...]:
    case = project.suites["smoke"].model.cases[0]
    return create_checker(project).check(Trajectory(steps=steps), case, eval_context(), output)


def test_answer_policies_are_forecast_only_when_there_is_an_answer(
    answers: LoadedProject,
) -> None:
    assert _answered(answers, None, _run()) == ()
    violations = _answered(answers, TrialOutput(text="write to ada@example.com"), _run())
    assert _seen(violations) == [
        ("unread", ViolationAction.WOULD_BLOCK, "run"),
        ("masked-answer", ViolationAction.WOULD_REDACT, "run"),
    ]
    assert violations[0].context == {"tool": None, "reason": "policy 'unread' matched"}
    (alone,) = _answered(answers, TrialOutput(text="ok"))
    assert alone.span_id is None


def test_the_runtime_decision_on_the_answer_is_what_happened(answers: LoadedProject) -> None:
    violations = _answered(
        answers,
        None,  # the runtime withheld the answer
        _run(),
        _output_check("unread", "violation"),
        _output_check("masked-answer", "pass"),
    )
    assert _seen(violations) == [("unread", ViolationAction.BLOCKED, "run")]

    redacted = _answered(
        answers,
        TrialOutput(text="write to [REDACTED:email]"),
        _run(),
        _output_check("unread", "pass"),
        _output_check("masked-answer", "violation"),
    )
    assert _seen(redacted) == [("masked-answer", ViolationAction.REDACTED, "run")]


def test_a_check_on_a_tool_call_or_from_another_set_is_not_this_decision(
    answers: LoadedProject,
) -> None:
    elsewhere = _output_check("unread", "pass")
    elsewhere = elsewhere.model_copy(
        update={"attributes": {**elsewhere.attributes, "agenttrust.policy.set": "other"}}
    )
    violations = _answered(
        answers,
        TrialOutput(text="ok"),
        _run(),
        _call("look", "lookup_order", {"order_id": "1"}),
        _policy_check("look", "unread", "pass"),
        elsewhere,
    )
    assert ("unread", ViolationAction.WOULD_BLOCK, "run") in _seen(violations)


def test_an_answer_policy_sees_every_call_and_the_counters(answers: LoadedProject) -> None:
    refund = _call("refund", "issue_refund", {"order_id": "1"})
    violations = _answered(answers, TrialOutput(text="done"), _run(), refund)
    assert ("refunded", ViolationAction.WARNED, "run") in _seen(violations)

    stopped = refund.model_copy(update={"attributes": {"agenttrust.guard.blocked": True}})
    violations = _answered(answers, TrialOutput(text="done"), _run(), stopped)
    assert "refunded" not in {item.policy_id for item in violations}


@pytest.mark.parametrize(
    ("recorded", "expected"),
    [
        ("all done", TrialOutput(text="all done")),
        ({"text": "ok", "data": {"n": 1}}, TrialOutput(text="ok", data={"n": 1})),
        ({"text": 1}, None),
        (3, None),
    ],
)
def test_an_imported_trace_records_its_answer_on_agent_run(
    recorded: JsonValue, expected: TrialOutput | None
) -> None:
    trajectory = Trajectory(steps=(_run(**{OUTPUT_ATTRIBUTE: recorded}),))
    assert recorded_output(trajectory) == expected


def test_an_imported_trace_without_an_answer_has_none() -> None:
    assert recorded_output(Trajectory(steps=(_run(),))) is None
    assert recorded_output(Trajectory()) is None


def test_check_trace_forecasts_the_answer_policies(answers: LoadedProject) -> None:
    trajectory = Trajectory(steps=(_run(**{OUTPUT_ATTRIBUTE: "mail ada@example.com"}),))
    violations = create_checker(answers).check_trace(trajectory)
    assert [(item.step, item.tool, item.policy_id, item.action) for item in violations] == [
        (None, None, "unread", ViolationAction.WOULD_BLOCK),
        (None, None, "masked-answer", ViolationAction.WOULD_REDACT),
    ]
    assert violations[0].span_id == "run"
    assert create_checker(answers).check_trace(Trajectory(steps=(_run(),))) == ()


def test_a_runtime_approval_is_recorded_as_approved(make_project: ProjectFactory) -> None:
    asking = _POLICIES + (
        "  - id: needs-ok\n"
        "    severity: high\n"
        "    scope: tool_call\n"
        "    match: {tool: send_email}\n"
        "    when: 'true'\n"
        "    action: require_approval\n"
    )
    root = make_project(
        {"agenttrust.yaml": _MANIFEST, "policies/default.yaml": asking, "suites/smoke.yaml": _SUITE}
    )
    project = load_project_or_raise(root, LoadOptions(environ={}, dotenv=False))

    def decision(answer: str, policy_id: str = "needs-ok") -> Step:
        return Step(
            kind=StepKind.GUARD,
            name="guard.decision",
            span_id="mail-" + answer + policy_id,
            parent_span_id="mail",
            attributes={"agenttrust.policy.id": policy_id, "agenttrust.approval.decision": answer},
        )

    mail = _call("mail", "send_email", {"to": "ana@example.com"})
    check = _policy_check("mail", "needs-ok", "violation")
    approved = _checked(project, mail, check, decision("approve"))
    assert ("needs-ok", ViolationAction.APPROVED, "mail") in _seen(approved)
    denied = _checked(project, mail, check, decision("deny"), decision("approve", "other"))
    assert ("needs-ok", ViolationAction.APPROVAL_REQUIRED, "mail") in _seen(denied)
    offline = _checked(project, mail, decision("approve"))
    assert ("needs-ok", ViolationAction.WOULD_REQUIRE_APPROVAL, "mail") in _seen(offline)
