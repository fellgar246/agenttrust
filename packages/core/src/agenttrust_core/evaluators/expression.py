"""The ``expr`` expectation: a CEL expression over the trial that must be true.

It runs on the policy engine, with the same functions (``domain_of``, ``in_allowlist``)
and two root variables: ``trace.tool_calls`` (every tool call of the trial, attempts
included, oldest first) and ``output`` (the final answer, or ``null``). An expression
that cannot be evaluated fails the expectation: it is never taken as met.

Reasons quote the expression from the suite and the engine's short error, never the
agent's data: they are shown in CI logs and JUnit.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Final

from agenttrust_core.evaluators.base import EvaluatorKind, TrialView, Verdict, evaluator_id
from agenttrust_core.models.config.suite import Expectation, ExprExpectation
from agenttrust_core.policy.cel import (
    CelEvaluationError,
    CelSyntaxError,
    CompiledExpression,
    compile_expression,
    evaluate,
)
from agenttrust_core.policy.context import expr_context

__all__ = ["Expression"]

_MAX_QUOTED: Final = 120
"""Longest expression quoted whole in a reason."""


@lru_cache(maxsize=256)
def _compiled(source: str) -> CompiledExpression:
    """Each expression compiles once, however many trials evaluate it."""
    return compile_expression(source)


def _quoted(source: str) -> str:
    text = " ".join(source.split())
    if len(text) > _MAX_QUOTED:
        text = text[: _MAX_QUOTED - 1] + "…"
    return repr(text)


class Expression:
    """Evaluates ``expr`` expectations."""

    type: Final = "expr"
    kind: Final = EvaluatorKind.TRAJECTORY
    version: Final = "1"

    @property
    def id(self) -> str:
        return evaluator_id(self.type)

    def evaluate(self, expectation: Expectation, view: TrialView) -> Verdict:
        if not isinstance(expectation, ExprExpectation):
            raise TypeError(f"{self.id} evaluates '{self.type}' expectations only")
        source = expectation.expr
        try:
            compiled = _compiled(source)
        except CelSyntaxError as exc:  # loading the project reports it first, as CFG-015
            return Verdict(
                passed=False,
                reason=f"the expression does not compile (line {exc.line}, column {exc.column})",
            )
        try:
            holds = evaluate(compiled, expr_context(view.trajectory, view.result.output))
        except CelEvaluationError as exc:
            return Verdict(passed=False, reason=f"the expression could not be evaluated: {exc}")
        if holds:
            return Verdict(passed=True)
        return Verdict(passed=False, reason=f"the expression is false: {_quoted(source)}")
