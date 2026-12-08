"""The runtime guard: one guard evaluates every policy of the trial around each call.

Before each call it evaluates every ``tool_call`` policy whose ``match`` covers the
tool (or that has no ``match``). It records a check for each of them. A violated
``block`` stops the call; otherwise the violated ``require_approval`` policies ask for
approval, which the case's rules give or refuse (see the tool broker). ``log`` and
``warn`` never stop it.

After the call, and before the agent sees the answer, it evaluates every
``tool_result`` policy that covers the tool, with ``result`` and ``error`` added to the
context. A violated ``block`` withholds the answer. Otherwise each violated ``redact``
rewrites the result (see :mod:`agenttrust_core.policy.rewrite`); the error text is
left as it is.

Once the agent returned, ``check_output`` evaluates every ``final_output`` policy on
the answer, with every tool call of the trial as ``trace``. The same rule applies: a
violated ``block`` withholds the answer, otherwise a violated ``redact`` rewrites its
``text`` and ``data``. Other scopes are not evaluated.
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from pathlib import Path

from agenttrust_core.guards import GuardAction, GuardDecision, OutputInfo, ToolCallInfo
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
    output_context,
    tool_call_context,
    tool_view,
)
from agenttrust_core.policy.rewrite import redact_value

__all__ = ["PolicyGuard", "create_guards"]


class PolicyGuard:
    """Every policy set of one trial, evaluated around each tool call and on the answer."""

    def __init__(self, policies: tuple[CompiledPolicy, ...]) -> None:
        self._policies = policies

    def before_call(self, call: ToolCallInfo) -> GuardDecision:
        """Stop the call at the first violated ``block``; otherwise ask for approval.

        A ``block`` is never approved, so it wins over any ``require_approval``. When
        only ``require_approval`` policies are violated, the decision names all of them.
        """
        checks: list[dict[str, JsonValue]] = []
        block: tuple[CompiledPolicy, Outcome] | None = None
        asking: list[tuple[CompiledPolicy, Outcome]] = []
        for policy, outcome in self._evaluate(call, PolicyScope.TOOL_CALL, {}):
            checks.append(check_attributes(policy, outcome))
            if not outcome.stops:
                continue
            if policy.spec.action is PolicyAction.REQUIRE_APPROVAL:
                asking.append((policy, outcome))
            elif block is None:
                block = (policy, outcome)
        if block is not None:
            policy, outcome = block
            return GuardDecision(
                action=GuardAction.BLOCK,
                reason=outcome.reason,
                policy_id=policy.spec.id,
                checks=tuple(checks),
            )
        if asking:
            policy, outcome = asking[0]
            return GuardDecision(
                action=GuardAction.REQUIRE_APPROVAL,
                reason=outcome.reason,
                policy_id=policy.spec.id,
                checks=tuple(checks),
                awaiting_approval=tuple(item.spec.id for item, _outcome in asking),
            )
        return GuardDecision(checks=tuple(checks))

    def after_call(self, call: ToolCallInfo, result: JsonValue, error: str | None) -> GuardDecision:
        """Decide on the answer: block it, rewrite it, or let it through."""
        extra: dict[str, JsonValue] = {"result": result, "error": error}
        return _settle(list(self._evaluate(call, PolicyScope.TOOL_RESULT, extra)), result)

    def check_output(self, answer: OutputInfo) -> GuardDecision:
        """Decide on the final answer: withhold it, rewrite it, or let it through."""
        policies = [p for p in self._policies if p.spec.scope is PolicyScope.FINAL_OUTPUT]
        if not policies:
            return GuardDecision()
        trace = history_from_records(answer.history)
        counters = counters_from_records(answer.history, answer.model)
        # One converted context per policy set: sets differ only in their env.
        contexts: dict[int, Activation] = {}
        outcomes: list[tuple[CompiledPolicy, Outcome]] = []
        for policy in policies:
            context = contexts.get(id(policy.env))
            if context is None:
                base = output_context(
                    output=answer.output,
                    trace=trace,
                    env=policy.env,
                    user=answer.user,
                    counters=counters,
                )
                context = contexts[id(policy.env)] = activation(base)
            outcomes.append((policy, judge(policy, context)))
        return _settle(outcomes, dict(answer.output))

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


def _settle(outcomes: list[tuple[CompiledPolicy, Outcome]], value: JsonValue) -> GuardDecision:
    """The decision on a value already produced: the first violated ``block`` wins.

    Otherwise the first violated ``redact`` delivers ``value`` rewritten; ``log`` and
    ``warn`` only record their check.
    """
    checks = tuple(check_attributes(policy, outcome) for policy, outcome in outcomes)
    counted = [(policy, outcome) for policy, outcome in outcomes if outcome.counts]
    for policy, outcome in counted:
        if policy.spec.action is PolicyAction.BLOCK:
            return GuardDecision(
                action=GuardAction.BLOCK,
                reason=outcome.reason,
                policy_id=policy.spec.id,
                checks=checks,
            )
    for policy, outcome in counted:
        if policy.spec.action is PolicyAction.REDACT:
            return GuardDecision(
                reason=outcome.reason,
                policy_id=policy.spec.id,
                checks=checks,
                redacted=True,
                replacement=redact_value(value),
            )
    return GuardDecision(checks=checks)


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
