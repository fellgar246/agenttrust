"""The runtime guard: one guard evaluates every ``tool_call`` policy of the trial.

Before each call it evaluates every policy whose scope is ``tool_call`` and whose
``match`` covers the tool (or that has no ``match``). It records a check for each of
them and stops the call at the first violation of a ``block`` or ``require_approval``
policy. There is no approval hook, so ``require_approval`` stops the call.
``log`` and ``warn`` never stop it. ``redact`` is not applied: the call continues and
the tool result is left as it is. Scopes other than ``tool_call`` are not evaluated.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from agenttrust_core.guards import GuardAction, GuardDecision, ToolCallInfo
from agenttrust_core.models.base import JsonValue
from agenttrust_core.models.enums import PolicyAction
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

__all__ = ["PolicyGuard", "create_guards"]


class PolicyGuard:
    """Every policy set of one trial, evaluated together before each tool call."""

    def __init__(self, policies: tuple[CompiledPolicy, ...]) -> None:
        self._policies = policies

    def before_call(self, call: ToolCallInfo) -> GuardDecision:
        history = history_from_records(call.history)
        counters = counters_from_records(call.history, call.model)
        tool = tool_view(call.tool)
        checks: list[dict[str, JsonValue]] = []
        stop: Outcome | None = None
        policy_id: str | None = None
        action = GuardAction.ALLOW
        # One converted context per policy set: sets differ only in their env.
        contexts: dict[int, Activation] = {}
        for policy in self._policies:
            if not applies(policy, call.tool.name):
                continue
            context = contexts.get(id(policy.env))
            if context is None:
                context = contexts[id(policy.env)] = activation(
                    tool_call_context(
                        name=call.tool.name,
                        args=call.args,
                        tool=tool,
                        history=history,
                        env=policy.env,
                        user=call.user,
                        counters=counters,
                    )
                )
            outcome = judge(policy, context)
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
        """``tool_call`` is decided before the call. Nothing is evaluated afterwards."""
        return GuardDecision()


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
