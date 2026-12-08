"""Run the examples declared on each policy.

An example's ``input`` is the CEL context. When it omits ``env``, the policy set's
``env`` is used. ``true`` is a violation and ``false`` is a pass. An evaluation error
is neither, so the example fails. ``on_error`` is a runtime action and does not
change that outcome. The result never stores the input.

An input may hold only the names the policy's scope gives an expression (``call``,
``result``, ``output``, ``user``, ``counters``... see ``policy.load``). Any other name
fails the example, with the closest valid name as a hint. The report also lists the
policies that declare no example.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from agenttrust_core.config.diagnostics import suggest
from agenttrust_core.config.hashing import HashKind, config_hash
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.models.base import JsonValue
from agenttrust_core.models.config.policy import PolicyTest
from agenttrust_core.policy.cel import CelEvaluationError, evaluate
from agenttrust_core.policy.compiled import CompiledPolicy, compile_policy_set
from agenttrust_core.policy.load import EVALUATED_SCOPES

__all__ = ["PolicyCaseResult", "PolicyTestReport", "UntestedPolicy", "run_policy_tests"]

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
class UntestedPolicy:
    """A policy that declares no example."""

    file: str
    policy_id: str


@dataclass(frozen=True, slots=True)
class PolicyTestReport:
    results: tuple[PolicyCaseResult, ...]
    untested: tuple[UntestedPolicy, ...] = ()
    """Policies with no example, in the order of ``results``. They do not fail the run."""

    @property
    def ok(self) -> bool:
        return all(item.ok for item in self.results)


def run_policy_tests(project: LoadedProject) -> PolicyTestReport:
    """Every example of every policy, in manifest order and then file order."""
    versions = project.hashes.policy_sets if project.hashes is not None else {}
    results: list[PolicyCaseResult] = []
    untested: list[UntestedPolicy] = []
    for name, loaded in project.policy_sets.items():
        version = versions.get(name) or config_hash(HashKind.POLICY_SET, loaded.model)
        compiled = compile_policy_set(loaded.model, version)
        for policy in compiled.policies:
            if not policy.spec.tests:
                untested.append(UntestedPolicy(file=loaded.path, policy_id=policy.spec.id))
            for index, case in enumerate(policy.spec.tests):
                results.append(_run(loaded.path, policy, index, case))
    return PolicyTestReport(tuple(results), tuple(untested))


def _run(file: str, policy: CompiledPolicy, index: int, case: PolicyTest) -> PolicyCaseResult:
    unknown = _unknown_name(policy, case)
    if unknown is not None:
        return PolicyCaseResult(
            file=file,
            policy_id=policy.spec.id,
            index=index,
            expect=case.expect,
            result="error",
            reason=unknown,
        )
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


def _unknown_name(policy: CompiledPolicy, case: PolicyTest) -> str | None:
    """Why the input names something the scope does not have, or ``None``.

    Scopes this version does not evaluate accept any name.
    """
    names = EVALUATED_SCOPES.get(policy.spec.scope)
    if names is None:
        return None
    unknown = sorted(set(case.input) - names)
    if not unknown:
        return None
    name = unknown[0]
    scope = policy.spec.scope.value
    best = suggest(name, names)
    hint = f"did you mean '{best}'?" if best else f"use {', '.join(sorted(names))}"
    return f"input has '{name}', which a {scope} policy does not see; {hint}"


def _context(policy: CompiledPolicy, case: PolicyTest) -> dict[str, JsonValue]:
    context = dict(case.input)
    if "env" not in context:
        context["env"] = dict(policy.env)
    return context
