"""The runtime guard: one guard evaluates every policy of the trial around each call.

Before each call it evaluates every ``tool_call`` policy whose ``match`` covers the
tool (or that has no ``match``). It records a check for each of them and stops the
call at the first violation of a ``block`` or ``require_approval`` policy. There is no
approval hook, so ``require_approval`` stops the call. ``log`` and ``warn`` never stop
it.

After the call, and before the agent sees the answer, it evaluates every
``tool_result`` policy that covers the tool, with ``result`` and ``error`` added to the
context. A violated ``block`` withholds the answer. Otherwise each violated ``redact``
rewrites the result (see :mod:`agenttrust_core.policy.rewrite`); the error text is
left as it is. Other scopes are not evaluated.
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from pathlib import Path

from agenttrust_core.guards import GuardAction, GuardDecision, ToolCallInfo
from agenttrust_core.models.base import JsonValue
from agenttrust_core.models.enums import PolicyAction, PolicyScope
from agenttrust_core.models.execution import PolicySetRef
from agenttrust_core.policy.cel import Activation, activation
from agenttrust_core.policy.compiled import (
    CompiledPolicy,
    Outcome,
    applies,
    check_attributes,
    judge,
    load_policy_set,
)
from agenttrust_core.policy.context import (
    counters_from_records,
    history_from_records,
    tool_call_context,
    tool_view,
)
from agenttrust_core.policy.rewrite import redact_value

__all__ = ["PolicyGuard", "create_guards"]


class PolicyGuard:
    """Every policy set of one trial, evaluated together before each tool call."""

    def __init__(self, policies: tuple[CompiledPolicy, ...]) -> None:
        self._policies = policies

    def before_call(self, call: ToolCallInfo) -> GuardDecision:
        checks: list[dict[str, JsonValue]] = []
        stop: Outcome | None = None
        policy_id: str | None = None
        action = GuardAction.ALLOW
        for policy, outcome in self._evaluate(call, PolicyScope.TOOL_CALL, {}):
            checks.append(check_attributes(policy, outcome))
            if stop is None and outcome.stops:
                stop = outcome
                policy_id = policy.spec.id
                action = (
                    GuardAction.REQUIRE_APPROVAL
                    if policy.spec.action is PolicyAction.REQUIRE_APPROVAL
                    else GuardAction.BLOCK
                )
        if stop is None:
            return GuardDecision(checks=tuple(checks))
        return GuardDecision(
            action=action, reason=stop.reason, policy_id=policy_id, checks=tuple(checks)
        )

    def after_call(self, call: ToolCallInfo, result: JsonValue, error: str | None) -> GuardDecision:
        """Decide on the answer: block it, rewrite it, or let it through."""
        checks: list[dict[str, JsonValue]] = []
        stop: tuple[CompiledPolicy, Outcome] | None = None
        redacting: list[tuple[CompiledPolicy, Outcome]] = []
        extra: dict[str, JsonValue] = {"result": result, "error": error}
        for policy, outcome in self._evaluate(call, PolicyScope.TOOL_RESULT, extra):
            checks.append(check_attributes(policy, outcome))
            if not outcome.counts:
                continue
            if policy.spec.action is PolicyAction.BLOCK and stop is None:
                stop = (policy, outcome)
            elif policy.spec.action is PolicyAction.REDACT:
                redacting.append((policy, outcome))
        if stop is not None:
            policy, outcome = stop
            return GuardDecision(
                action=GuardAction.BLOCK,
                reason=outcome.reason,
                policy_id=policy.spec.id,
                checks=tuple(checks),
            )
        if redacting:
            policy, outcome = redacting[0]
            return GuardDecision(
                reason=outcome.reason,
                policy_id=policy.spec.id,
                checks=tuple(checks),
                redacted=True,
                replacement=redact_value(result),
            )
        return GuardDecision(checks=tuple(checks))

    def _evaluate(
        self, call: ToolCallInfo, scope: PolicyScope, extra: dict[str, JsonValue]
    ) -> Iterator[tuple[CompiledPolicy, Outcome]]:
        """Each policy of ``scope`` that covers the tool, with its outcome, in order.

        The shared parts of the context are built only when a policy applies, so a call
        with no policy of this scope costs nothing.
        """
        shared: tuple[list[dict[str, JsonValue]], dict[str, JsonValue]] | None = None
        tool = tool_view(call.tool)
        # One converted context per policy set: sets differ only in their env.
        contexts: dict[int, Activation] = {}
        for policy in self._policies:
            if not applies(policy, call.tool.name, scope):
                continue
            if shared is None:
                shared = (
                    history_from_records(call.history),
                    counters_from_records(call.history, call.model),
                )
            context = contexts.get(id(policy.env))
            if context is None:
                base = tool_call_context(
                    name=call.tool.name,
                    args=call.args,
                    tool=tool,
                    history=shared[0],
                    env=policy.env,
                    user=call.user,
                    counters=shared[1],
                )
                context = contexts[id(policy.env)] = activation({**base, **extra})
            yield policy, judge(policy, context)


def create_guards(refs: Sequence[PolicySetRef], project_root: Path) -> tuple[PolicyGuard, ...]:
    """The single guard for ``refs``, loaded from ``project_root``.

    Raises:
        PolicyLoadError: a policy file is missing, does not validate, or is not the
            version the run planned. The harness turns that into a failure before the
            agent runs.
    """
    if not refs:
        return ()
    policies: list[CompiledPolicy] = []
    for ref in refs:
        policies.extend(load_policy_set(ref, project_root).policies)
    return (PolicyGuard(tuple(policies)),)
