"""Expectation types this version cannot evaluate yet.

Their expectations are reported as *not evaluated*: they neither pass nor fail the
trial, and the report says how many there were. They are never counted as met.
"""

from __future__ import annotations

from dataclasses import dataclass

from agenttrust_core.evaluators.base import EvaluatorKind, TrialView, Verdict, evaluator_id
from agenttrust_core.models.config.suite import Expectation

__all__ = ["NotEvaluated"]


@dataclass(frozen=True, slots=True)
class NotEvaluated:
    """Answers ``passed=None`` for every expectation of its type."""

    type: str
    kind: EvaluatorKind = EvaluatorKind.TRAJECTORY
    version: str = "0"

    @property
    def id(self) -> str:
        return evaluator_id(self.type)

    def evaluate(self, expectation: Expectation, view: TrialView) -> Verdict:
        return Verdict(passed=None, reason=f"{self.type} expectations are not evaluated yet")
