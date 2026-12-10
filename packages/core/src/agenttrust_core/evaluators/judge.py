"""``llm_judge`` expectations: a model scores the trial against a rubric.

The evaluator only asks; the judges (``agenttrust_core.judges``) hold the models,
cassettes and cache. Without them, as in a run that has no judge configured, the
expectation is left unevaluated with the reason.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final, Protocol

from agenttrust_core.evaluators.base import EvaluatorKind, TrialView, Verdict, evaluator_id
from agenttrust_core.models.config.suite import Expectation, LlmJudgeExpectation

__all__ = ["JUDGE_VERSION", "Judge", "LlmJudge"]

JUDGE_VERSION: Final = "1"


class Judge(Protocol):
    """Scores one trial against an ``llm_judge`` expectation's rubric."""

    def judge(self, expectation: LlmJudgeExpectation, view: TrialView) -> Verdict: ...


@dataclass(frozen=True, slots=True)
class LlmJudge:
    judges: Judge | None = None
    type: str = "llm_judge"
    kind: EvaluatorKind = EvaluatorKind.JUDGE
    version: str = JUDGE_VERSION

    @property
    def id(self) -> str:
        return evaluator_id(self.type)

    def evaluate(self, expectation: Expectation, view: TrialView) -> Verdict:
        assert isinstance(expectation, LlmJudgeExpectation)  # noqa: S101 - routed by type
        if self.judges is None:
            return Verdict(
                passed=None,
                reason="no judge runs here: llm_judge expectations are scored by "
                "'agenttrust run' with the judge named in agenttrust.yaml",
            )
        return self.judges.judge(expectation, view)
