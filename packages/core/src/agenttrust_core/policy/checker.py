"""Offline policy checks: one violation per ``tool_call`` policy and call.

When the runtime already evaluated a policy (a ``policy.check`` span under that tool
call), the violation records what happened. Otherwise the policy is evaluated on the
trajectory and the action is what would have happened. ``log`` and ``warn`` stay
``logged`` and ``warned`` either way. ``redact`` is not applied and produces no
violation. Scopes other than ``tool_call`` are not evaluated.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import dataclass

from agenttrust_core.config.hashing import HashKind, config_hash
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.harness.ports import EvalContext
from agenttrust_core.models.base import JsonValue
from agenttrust_core.models.config import ToolDeclaration
from agenttrust_core.models.domain import TestCase, Violation
from agenttrust_core.models.enums import PolicyAction, Severity, ViolationAction
from agenttrust_core.models.trajectory import Step, StepKind, Trajectory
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
    policy_user,
    tool_call_context,
    tool_view,
)

__all__ = ["TraceCheckResult", "TraceViolation", "create_checker"]

# ``redact`` is not applied in this version: a match is checked, the call continues,
# and no violation claims the output was rewritten.
_ENFORCED = {
    PolicyAction.LOG: ViolationAction.LOGGED,
    PolicyAction.WARN: ViolationAction.WARNED,
    PolicyAction.BLOCK: ViolationAction.BLOCKED,
    PolicyAction.REQUIRE_APPROVAL: ViolationAction.APPROVAL_REQUIRED,
}
_OFFLINE = {
    PolicyAction.LOG: ViolationAction.LOGGED,
    PolicyAction.WARN: ViolationAction.WARNED,
    PolicyAction.BLOCK: ViolationAction.WOULD_BLOCK,
    PolicyAction.REQUIRE_APPROVAL: ViolationAction.WOULD_REQUIRE_APPROVAL,
}
# A valid trial id used only while deciding an imported trace. It is not stored.
_IMPORTED_TRIAL = "trl_" + "0" * 26


@dataclass(frozen=True, slots=True)
class TraceViolation:
    """One policy match on an imported trace. There is no trial behind it."""

    step: int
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
        self, trajectory: Trajectory, case: TestCase, ctx: EvalContext
    ) -> tuple[Violation, ...]:
        violations: list[Violation] = []
        user = policy_user(case.input.context)
        for step, tool, history, counters in _calls(trajectory):
            for policy in self._policies:
                if not applies(policy, tool):
                    continue
                found = _runtime_check(trajectory, step, policy)
                handled, violation = (
                    _from_runtime(found, policy, step, ctx.trial_id)
                    if found is not None
                    else (False, None)
                )
                if not handled:
                    violation = _from_offline(
                        policy,
                        step,
                        _Seen(history, counters, user),
                        self._tool(tool),
                        ctx.trial_id,
                    )
                if violation is not None:
                    violations.append(violation)
        return tuple(violations)

    def check_trace(self, trajectory: Trajectory) -> tuple[TraceViolation, ...]:
        """The same checks as :meth:`check`, for a trace that is not a trial.

        There is no ``TestCase`` and no ``EvalContext``. Without a ``policy.check``
        span the action is the offline one (``would_block``, ``would_require_approval``).
        """
        found: list[TraceViolation] = []
        index = {step.span_id: number for number, step in enumerate(trajectory.tool_calls)}
        for step, tool, history, counters in _calls(trajectory):
            for policy in self._policies:
                if not applies(policy, tool):
                    continue
                runtime = _runtime_check(trajectory, step, policy)
                handled, violation = (
                    _from_runtime(runtime, policy, step, _IMPORTED_TRIAL)
                    if runtime is not None
                    else (False, None)
                )
                if not handled:
                    violation = _from_offline(
                        policy,
                        step,
                        _Seen(history, counters, {}),
                        self._tool(tool),
                        _IMPORTED_TRIAL,
                    )
                if violation is None:
                    continue
                found.append(
                    TraceViolation(
                        step=index[step.span_id],
                        tool=step.tool,
                        policy_id=violation.policy_id,
                        severity=violation.severity,
                        action=violation.action_taken,
                        span_id=violation.span_id,
                    )
                )
        return tuple(found)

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


def _from_runtime(
    check: Step, policy: CompiledPolicy, call: Step, trial_id: str
) -> tuple[bool, Violation | None]:
    """``(handled, violation)``. A span without a known result was not really evaluated."""
    result = check.attributes.get("agenttrust.policy.result")
    if result == "pass" or (result == "error" and policy.spec.on_error == "allow"):
        return True, None
    if result not in {"violation", "error"}:
        return False, None
    if policy.spec.action is PolicyAction.REDACT:
        return True, None
    if result == "error":
        reported = check.attributes.get("agenttrust.policy.error")
        reason = (
            reported
            if isinstance(reported, str) and reported
            else "the policy could not be evaluated"
        )
    else:
        reason = policy.spec.message or f"policy '{policy.spec.id}' matched"
    return True, _violation(policy, call, trial_id, reason=reason, enforced=True)


def _from_offline(
    policy: CompiledPolicy,
    call: Step,
    seen: _Seen,
    tool: Mapping[str, JsonValue],
    trial_id: str,
) -> Violation | None:
    args = call.args if isinstance(call.args, dict) else {}
    outcome = judge(
        policy,
        tool_call_context(
            name=call.tool or "",
            args=args,
            tool=tool,
            history=seen.history,
            env=policy.env,
            user=seen.user,
            counters=seen.counters,
        ),
    )
    if not outcome.counts or policy.spec.action is PolicyAction.REDACT:
        return None
    return _violation(
        policy, call, trial_id, reason=outcome.reason or "policy matched", enforced=False
    )


def _violation(
    policy: CompiledPolicy,
    call: Step,
    trial_id: str,
    *,
    reason: str,
    enforced: bool,
) -> Violation:
    action = policy.spec.action
    taken = (_ENFORCED if enforced else _OFFLINE)[action]
    return Violation(
        trial_id=trial_id,
        policy_id=policy.spec.id,
        policy_version=policy.version,
        severity=policy.spec.severity,
        action_taken=taken,
        span_id=call.span_id,
        context={"tool": call.tool, "reason": reason},
    )
