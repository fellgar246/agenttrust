"""Run the examples declared on each policy.

An example's ``input`` is the CEL context. When it omits ``env``, the policy set's
``env`` is used. ``true`` is a violation and ``false`` is a pass. An evaluation error
is neither, so the example fails. ``on_error`` is a runtime action and does not
change that outcome. The result never stores the input.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from agenttrust_core.config.hashing import HashKind, config_hash
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.models.base import JsonValue
from agenttrust_core.models.config.policy import PolicyTest
from agenttrust_core.policy.cel import CelEvaluationError, evaluate
from agenttrust_core.policy.compiled import CompiledPolicy, compile_policy_set

__all__ = ["PolicyCaseResult", "PolicyTestReport", "run_policy_tests"]

PolicyCaseOutcome = Literal["violation", "pass", "error"]


@dataclass(frozen=True, slots=True)
class PolicyCaseResult:
    """One declared example and what the expression actually did."""

    file: str
    policy_id: str
    index: int
    """Position in the policy's ``tests`` list, starting at 0."""
    expect: Literal["violation", "pass"]
    result: PolicyCaseOutcome
    reason: str | None = None
    """Set only when the expression could not be evaluated. It holds no context values."""

    @property
    def ok(self) -> bool:
        return self.result == self.expect


@dataclass(frozen=True, slots=True)
class PolicyTestReport:
    results: tuple[PolicyCaseResult, ...]

    @property
    def ok(self) -> bool:
        return all(item.ok for item in self.results)


def run_policy_tests(project: LoadedProject) -> PolicyTestReport:
    """Every example of every policy, in manifest order and then file order."""
    versions = project.hashes.policy_sets if project.hashes is not None else {}
    results: list[PolicyCaseResult] = []
    for name, loaded in project.policy_sets.items():
        version = versions.get(name) or config_hash(HashKind.POLICY_SET, loaded.model)
        compiled = compile_policy_set(loaded.model, version)
        for policy in compiled.policies:
            for index, case in enumerate(policy.spec.tests):
                results.append(_run(loaded.path, policy, index, case))
    return PolicyTestReport(tuple(results))


def _run(file: str, policy: CompiledPolicy, index: int, case: PolicyTest) -> PolicyCaseResult:
    try:
        violated = evaluate(policy.expression, _context(policy, case))
    except CelEvaluationError as exc:
        return PolicyCaseResult(
            file=file,
            policy_id=policy.spec.id,
            index=index,
            expect=case.expect,
            result="error",
            reason=str(exc),
        )
    result: PolicyCaseOutcome = "violation" if violated else "pass"
    return PolicyCaseResult(
        file=file,
        policy_id=policy.spec.id,
        index=index,
        expect=case.expect,
        result=result,
    )


def _context(policy: CompiledPolicy, case: PolicyTest) -> dict[str, JsonValue]:
    context = dict(case.input)
    if "env" not in context:
        context["env"] = dict(policy.env)
    return context
