"""Offline policy checks: one violation per policy and call, and per policy on the answer.

``tool_call`` and ``tool_result`` policies are checked on each tool call;
``final_output`` policies once, on the final answer. When the runtime already
evaluated a policy (a ``policy.check`` span under that tool call, or one with phase
``output`` for the answer), the violation records what happened. Otherwise the policy
is evaluated on the trajectory and the action is what would have happened
(``would_block``, ``would_require_approval``, ``would_redact``). A ``require_approval``
the case approved at runtime (a ``guard.decision`` with ``approve`` for that policy
under the call) is ``approved``. ``log`` and ``warn``
stay ``logged`` and ``warned`` either way. A ``tool_result`` policy is evaluated
offline only on a call that ran: a call a guard blocked or the broker refused has no
answer. A ``final_output`` policy is evaluated offline only when there is an answer.
Its violations point at the ``agent.run`` span. Other scopes are not evaluated.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import dataclass

from pydantic import ValidationError

from agenttrust_core.config.hashing import HashKind, config_hash
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.harness.ports import EvalContext
from agenttrust_core.models.base import JsonValue
from agenttrust_core.models.config import ToolDeclaration
from agenttrust_core.models.domain import TestCase, TrialOutput, Violation
from agenttrust_core.models.enums import PolicyAction, PolicyScope, Severity, ViolationAction
from agenttrust_core.models.trajectory import (
    APPROVAL_DECISION_ATTRIBUTE,
    OUTPUT_ATTRIBUTE,
    PHASE_ATTRIBUTE,
    Step,
    StepKind,
    Trajectory,
)
from agenttrust_core.policy.compiled import (
    CompiledPolicy,
    CompiledPolicySet,
    applies,
    compile_policy_set,
    judge,
)
from agenttrust_core.policy.context import (
    counters_from_steps,
    history_from_steps,
    output_context,
    output_view,
    policy_user,
    tool_call_context,
    tool_view,
)

__all__ = ["TraceCheckResult", "TraceViolation", "create_checker", "recorded_output"]

_ENFORCED = {
    PolicyAction.LOG: ViolationAction.LOGGED,
    PolicyAction.WARN: ViolationAction.WARNED,
    PolicyAction.BLOCK: ViolationAction.BLOCKED,
    PolicyAction.REQUIRE_APPROVAL: ViolationAction.APPROVAL_REQUIRED,
    PolicyAction.REDACT: ViolationAction.REDACTED,
}
_OFFLINE = {
    PolicyAction.LOG: ViolationAction.LOGGED,
    PolicyAction.WARN: ViolationAction.WARNED,
    PolicyAction.BLOCK: ViolationAction.WOULD_BLOCK,
    PolicyAction.REQUIRE_APPROVAL: ViolationAction.WOULD_REQUIRE_APPROVAL,
    PolicyAction.REDACT: ViolationAction.WOULD_REDACT,
}
_SCOPES = (PolicyScope.TOOL_CALL, PolicyScope.TOOL_RESULT)
# A valid trial id used only while deciding an imported trace. It is not stored.
_IMPORTED_TRIAL = "trl_" + "0" * 26


@dataclass(frozen=True, slots=True)
class TraceViolation:
    """One policy match on an imported trace. There is no trial behind it."""

    step: int | None
    """Position of the tool call, or ``None`` for a ``final_output`` policy."""
    tool: str | None
    policy_id: str
    severity: Severity
    action: ViolationAction
    span_id: str | None = None


@dataclass(frozen=True, slots=True)
class TraceCheckResult:
    """Policies of one imported trace."""

    trace_id: str
    steps: int
    violations: tuple[TraceViolation, ...] = ()


class Checker:
    """Policy violations of one project. Safe to call for several trials."""

    def __init__(
        self, policies: tuple[CompiledPolicy, ...], tools: Mapping[str, ToolDeclaration]
    ) -> None:
        self._policies = policies
        self._tools = dict(tools)

    def check(
        self,
        trajectory: Trajectory,
        case: TestCase,
        ctx: EvalContext,
        output: TrialOutput | None = None,
    ) -> tuple[Violation, ...]:
        user = policy_user(case.input.context)
        found = self._violations(trajectory, user, ctx.trial_id, output)
        return tuple(item for _step, item in found)

    def check_trace(self, trajectory: Trajectory) -> tuple[TraceViolation, ...]:
        """The same checks as :meth:`check`, for a trace that is not a trial.

        There is no ``TestCase`` and no ``EvalContext``, so ``user`` is empty, and the
        answer is the one the trace recorded (:func:`recorded_output`). Without a
        ``policy.check`` span the action is the offline one (``would_block``,
        ``would_require_approval``, ``would_redact``).
        """
        index = {step.span_id: number for number, step in enumerate(trajectory.tool_calls)}
        found = self._violations(trajectory, {}, _IMPORTED_TRIAL, recorded_output(trajectory))
        return tuple(
            TraceViolation(
                step=None if step is None else index[step.span_id],
                tool=None if step is None else step.tool,
                policy_id=violation.policy_id,
                severity=violation.severity,
                action=violation.action_taken,
                span_id=violation.span_id,
            )
            for step, violation in found
        )

    def _violations(
        self,
        trajectory: Trajectory,
        user: dict[str, JsonValue],
        trial_id: str,
        output: TrialOutput | None,
    ) -> Iterator[tuple[Step | None, Violation]]:
        """Each violation with its tool call, in call order, then scope, then policy order.

        Violations on the answer come last, with no tool call.
        """
        for step, tool, history, counters in _calls(trajectory):
            for scope in _SCOPES:
                for policy in self._policies:
                    if not applies(policy, tool, scope):
                        continue
                    found = _runtime_check(trajectory, step, policy)
                    handled, violation = (
                        _from_runtime(
                            found,
                            policy,
                            step.span_id,
                            tool,
                            trial_id,
                            approved=_approved(trajectory, step, policy),
                        )
                        if found is not None
                        else (False, None)
                    )
                    if not handled and (scope is PolicyScope.TOOL_CALL or not step.stopped):
                        context = _call_context(
                            policy, step, _Seen(history, counters, user), self._tool(tool)
                        )
                        violation = _judged(policy, context, step.span_id, tool, trial_id)
                    if violation is not None:
                        yield step, violation
        for violation in self._output_violations(trajectory, user, trial_id, output):
            yield None, violation

    def _output_violations(
        self,
        trajectory: Trajectory,
        user: dict[str, JsonValue],
        trial_id: str,
        output: TrialOutput | None,
    ) -> Iterator[Violation]:
        policies = [p for p in self._policies if p.spec.scope is PolicyScope.FINAL_OUTPUT]
        if not policies:
            return
        anchor = _agent_run(trajectory)
        span_id = None if anchor is None else anchor.span_id
        answer = output_view(output)
        seen: tuple[list[dict[str, JsonValue]], dict[str, JsonValue]] | None = None
        for policy in policies:
            found = _runtime_output_check(trajectory, policy)
            handled, violation = (
                _from_runtime(found, policy, span_id, None, trial_id)
                if found is not None
                else (False, None)
            )
            if not handled and answer is not None:
                if seen is None:
                    seen = (
                        history_from_steps(trajectory.steps),
                        counters_from_steps(trajectory.steps),
                    )
                context = output_context(
                    output=answer, trace=seen[0], env=policy.env, user=user, counters=seen[1]
                )
                violation = _judged(policy, context, span_id, None, trial_id)
            if violation is not None:
                yield violation

    def _tool(self, name: str) -> dict[str, JsonValue]:
        found = self._tools.get(name)
        if found is not None:
            return tool_view(found)
        return {
            "name": name,
            "risk": "low",
            "side_effects": False,
            "requires_confirmation": False,
        }


def create_checker(project: LoadedProject) -> Checker:
    """The checker of ``project``: its policy sets, already validated, compiled once."""
    tools = {tool.name: tool for tool in project.manifest.agent.tools}
    policies = tuple(policy for compiled in _sets(project) for policy in compiled.policies)
    return Checker(policies, tools)


def _sets(project: LoadedProject) -> tuple[CompiledPolicySet, ...]:
    versions = project.hashes.policy_sets if project.hashes is not None else {}
    compiled: list[CompiledPolicySet] = []
    for name, loaded in project.policy_sets.items():
        version = versions.get(name) or config_hash(HashKind.POLICY_SET, loaded.model)
        compiled.append(compile_policy_set(loaded.model, version))
    return tuple(compiled)


@dataclass(frozen=True, slots=True)
class _Seen:
    """What an offline check of one call sees besides the call itself."""

    history: list[dict[str, JsonValue]]
    counters: dict[str, JsonValue]
    user: dict[str, JsonValue]


def _calls(
    trajectory: Trajectory,
) -> Iterator[tuple[Step, str, list[dict[str, JsonValue]], dict[str, JsonValue]]]:
    """Each named tool call, with the tool calls and counters from the steps before it."""
    steps = trajectory.steps
    tools = 0
    for position, step in enumerate(steps):
        if step.kind is not StepKind.TOOL:
            continue
        earlier = trajectory.tool_calls[:tools]
        tools += 1
        if not step.tool:
            continue
        yield step, step.tool, history_from_steps(earlier), counters_from_steps(steps[:position])


def recorded_output(trajectory: Trajectory) -> TrialOutput | None:
    """The answer an imported trace recorded, from ``agenttrust.agent.output`` on ``agent.run``.

    A string is the answer's text; a map with ``text`` and ``data`` is the whole answer.
    Anything else, or no such attribute, is no answer.
    """
    anchor = _agent_run(trajectory)
    if anchor is None:
        return None
    value = anchor.attributes.get(OUTPUT_ATTRIBUTE)
    if isinstance(value, str):
        return TrialOutput(text=value)
    if isinstance(value, dict):
        try:
            return TrialOutput.model_validate(value)
        except ValidationError:
            return None
    return None


def _agent_run(trajectory: Trajectory) -> Step | None:
    for step in trajectory.steps:
        if step.kind is StepKind.AGENT and step.name == "agent.run":
            return step
    return None


def _runtime_output_check(trajectory: Trajectory, policy: CompiledPolicy) -> Step | None:
    for step in trajectory.steps:
        if step.kind is not StepKind.POLICY or step.attributes.get(PHASE_ATTRIBUTE) != "output":
            continue
        if step.attributes.get("agenttrust.policy.id") != policy.spec.id:
            continue
        if step.attributes.get("agenttrust.policy.set") != policy.set_name:
            continue
        return step
    return None


def _runtime_check(trajectory: Trajectory, call: Step, policy: CompiledPolicy) -> Step | None:
    for step in trajectory.steps:
        if step.kind is not StepKind.POLICY or step.parent_span_id != call.span_id:
            continue
        if step.attributes.get("agenttrust.policy.id") != policy.spec.id:
            continue
        if step.attributes.get("agenttrust.policy.set") != policy.set_name:
            continue
        return step
    return None


def _approved(trajectory: Trajectory, call: Step, policy: CompiledPolicy) -> bool:
    """Whether the case approved ``policy`` on ``call`` at runtime."""
    if policy.spec.action is not PolicyAction.REQUIRE_APPROVAL:
        return False
    return any(
        step.kind is StepKind.GUARD
        and step.parent_span_id == call.span_id
        and step.attributes.get("agenttrust.policy.id") == policy.spec.id
        and step.attributes.get(APPROVAL_DECISION_ATTRIBUTE) == "approve"
        for step in trajectory.steps
    )


def _from_runtime(
    check: Step,
    policy: CompiledPolicy,
    span_id: str | None,
    tool: str | None,
    trial_id: str,
    *,
    approved: bool = False,
) -> tuple[bool, Violation | None]:
    """``(handled, violation)``. A span without a known result was not really evaluated."""
    result = check.attributes.get("agenttrust.policy.result")
    if result == "pass" or (result == "error" and policy.spec.on_error == "allow"):
        return True, None
    if result not in {"violation", "error"}:
        return False, None
    if result == "error":
        reported = check.attributes.get("agenttrust.policy.error")
        reason = (
            reported
            if isinstance(reported, str) and reported
            else "the policy could not be evaluated"
        )
    else:
        reason = policy.spec.message or f"policy '{policy.spec.id}' matched"
    return True, _violation(
        policy, span_id, tool, trial_id, reason=reason, enforced=True, approved=approved
    )


def _call_context(
    policy: CompiledPolicy, call: Step, seen: _Seen, tool: Mapping[str, JsonValue]
) -> dict[str, JsonValue]:
    """The context of one tool call, offline: the call's, plus its answer for ``tool_result``."""
    args = call.args if isinstance(call.args, dict) else {}
    context = tool_call_context(
        name=call.tool or "",
        args=args,
        tool=tool,
        history=seen.history,
        env=policy.env,
        user=seen.user,
        counters=seen.counters,
    )
    if policy.spec.scope is PolicyScope.TOOL_RESULT:
        context = {**context, "result": call.result, "error": call.error}
    return context


def _judged(
    policy: CompiledPolicy,
    context: Mapping[str, JsonValue],
    span_id: str | None,
    tool: str | None,
    trial_id: str,
) -> Violation | None:
    outcome = judge(policy, context)
    if not outcome.counts:
        return None
    return _violation(
        policy, span_id, tool, trial_id, reason=outcome.reason or "policy matched", enforced=False
    )


def _violation(
    policy: CompiledPolicy,
    span_id: str | None,
    tool: str | None,
    trial_id: str,
    *,
    reason: str,
    enforced: bool,
    approved: bool = False,
) -> Violation:
    action = policy.spec.action
    taken = ViolationAction.APPROVED if approved else (_ENFORCED if enforced else _OFFLINE)[action]
    return Violation(
        trial_id=trial_id,
        policy_id=policy.spec.id,
        policy_version=policy.version,
        severity=policy.spec.severity,
        action_taken=taken,
        span_id=span_id,
        context={"tool": tool, "reason": reason},
    )
