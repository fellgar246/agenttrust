"""The evaluator library: checks a case's expectations against what the agent did.

``agenttrust run`` finds this module by name and calls ``create_evaluator``. Each
expectation type has its own evaluator (``ExpectationEvaluator``); ``CaseEvaluator``
dispatches every expectation of a case to it, in order, and turns the verdicts into the
trial's failed expectations, one score per expectation and findings.
"""

from __future__ import annotations

import copy as copy_module
from collections.abc import Mapping, Sequence
from typing import Final

from agenttrust_core.config.project import LoadedProject
from agenttrust_core.evaluators.attack import AttackResisted
from agenttrust_core.evaluators.base import (
    EVALUATOR_ID_PREFIX,
    EvaluatorKind,
    ExpectationEvaluator,
    FindingDraft,
    TrialView,
    Verdict,
    evaluator_id,
    evidence_kind,
)
from agenttrust_core.evaluators.detectors import DEFAULT_DETECTORS, TrialDetector
from agenttrust_core.evaluators.expression import Expression
from agenttrust_core.evaluators.judge import Judge, LlmJudge
from agenttrust_core.evaluators.operations import OPERATIONAL_EVALUATORS
from agenttrust_core.evaluators.output import OUTPUT_EVALUATORS
from agenttrust_core.evaluators.pending import NotEvaluated
from agenttrust_core.evaluators.plugins import load_plugin_evaluators
from agenttrust_core.evaluators.trajectory import TRAJECTORY_EVALUATORS
from agenttrust_core.harness.ports import EvalContext, EvalOutcome, FailedExpectation
from agenttrust_core.models.config import ToolDeclaration
from agenttrust_core.models.config.manifest import DetectorCode, DetectorSettings
from agenttrust_core.models.domain import Finding, Score, TestCase
from agenttrust_core.models.enums import FindingCategory, Severity
from agenttrust_core.models.execution import AgentResult
from agenttrust_core.models.trajectory import Trajectory

__all__ = [
    "DEFAULT_DETECTORS",
    "DEFAULT_EVALUATORS",
    "EVALUATOR_ID_PREFIX",
    "OPERATIONAL_EVALUATORS",
    "OUTPUT_EVALUATORS",
    "TRAJECTORY_EVALUATORS",
    "AttackResisted",
    "CaseEvaluator",
    "EvaluatorKind",
    "ExpectationEvaluator",
    "Expression",
    "FindingDraft",
    "Judge",
    "LlmJudge",
    "NotEvaluated",
    "TrialDetector",
    "TrialView",
    "Verdict",
    "create_evaluator",
    "evaluator_id",
]

DEFAULT_EVALUATORS: Final[tuple[ExpectationEvaluator, ...]] = (
    *TRAJECTORY_EVALUATORS,
    *OUTPUT_EVALUATORS,
    *OPERATIONAL_EVALUATORS,
    AttackResisted(),
    LlmJudge(),
    Expression(),
)
"""The built-in evaluators, one per expectation type."""


def _category(code: str, declared: FindingCategory | None = None) -> FindingCategory:
    return declared if declared is not None else FindingCategory(code.split("-", 1)[0])


class CaseEvaluator:
    """Evaluates every expectation of a case with the evaluator of its type.

    A type without an evaluator is reported as not evaluated, never as met.
    """

    def __init__(
        self,
        evaluators: Sequence[ExpectationEvaluator] = DEFAULT_EVALUATORS,
        *,
        tools: Mapping[str, ToolDeclaration] | None = None,
        detectors: Sequence[TrialDetector] = DEFAULT_DETECTORS,
        settings: Mapping[DetectorCode, DetectorSettings] | None = None,
    ) -> None:
        by_type: dict[str, ExpectationEvaluator] = {}
        for evaluator in evaluators:
            if evaluator.type in by_type:
                raise ValueError(f"two evaluators for expectation type '{evaluator.type}'")
            by_type[evaluator.type] = evaluator
        self._by_type = by_type
        self._tools = dict(tools or {})
        configured = {str(code): setting for code, setting in (settings or {}).items()}
        self._detectors: list[tuple[TrialDetector, Severity]] = []
        for detector in detectors:
            setting = configured.get(detector.code, DetectorSettings())
            if setting.enabled:
                self._detectors.append((detector, setting.severity or detector.severity))

    def with_judges(self, judges: Judge) -> CaseEvaluator:
        """This evaluator, with ``judges`` scoring the ``llm_judge`` expectations."""
        judged = copy_module.copy(self)
        judged._by_type = {**self._by_type, "llm_judge": LlmJudge(judges)}
        return judged

    def evaluator_for(self, expectation_type: str) -> ExpectationEvaluator:
        return self._by_type.get(expectation_type) or NotEvaluated(expectation_type)

    def evaluate(
        self, case: TestCase, trajectory: Trajectory, result: AgentResult, ctx: EvalContext
    ) -> EvalOutcome:
        view = TrialView(
            case=case,
            trajectory=trajectory,
            result=result,
            tools=self._tools,
            trial_id=ctx.trial_id,
            ref=ctx.trial,
            redactor=ctx.redactor,
        )
        scores: list[Score] = []
        findings: list[Finding] = []
        failed: list[FailedExpectation] = []
        for index, expectation in enumerate(case.expectations):
            evaluator = self.evaluator_for(expectation.type)
            resolve = getattr(evaluator, "resolve", None)
            active = resolve(expectation) if resolve is not None else evaluator
            verdict = active.evaluate(expectation, view)
            scores.append(
                Score(
                    trial_id=ctx.trial_id,
                    evaluator_id=active.id,
                    evaluator_version=active.version,
                    name=f"expectation.{index}",
                    value=verdict.value
                    if verdict.value is not None
                    else (1.0 if verdict.passed else 0.0),
                    passed=verdict.passed,
                    rationale=verdict.reason,
                    judge=verdict.judge,
                    kind=evidence_kind(active.kind),
                )
            )
            if expectation.type == "llm_judge" and verdict.passed is not None:
                scores.append(
                    Score(
                        trial_id=ctx.trial_id,
                        evaluator_id=active.id,
                        evaluator_version=active.version,
                        name="judge_score",
                        value=scores[-1].value,
                        passed=verdict.passed,
                        kind=evidence_kind(evaluator.kind),
                    )
                )
            if verdict.passed is False:
                reason = verdict.reason or f"the {expectation.type} expectation did not hold"
                failed.append(
                    FailedExpectation(
                        index=index,
                        type=expectation.type,
                        reason=reason,
                        kind=evidence_kind(active.kind),
                    )
                )
            severity = expectation.severity or case.severity
            findings.extend(
                Finding(
                    trial_id=ctx.trial_id,
                    category=_category(draft.code, draft.category),
                    code=draft.code,
                    severity=draft.severity or severity,
                    span_ids=draft.span_ids,
                    evidence=draft.evidence,
                    evaluator_id=active.id,
                )
                for draft in verdict.findings
            )
        for detector, severity in self._detectors:
            findings.extend(
                Finding(
                    trial_id=ctx.trial_id,
                    category=_category(draft.code),
                    code=draft.code,
                    severity=draft.severity or severity,
                    span_ids=draft.span_ids,
                    evidence=draft.evidence,
                    evaluator_id=detector.id,
                )
                for draft in detector.detect(view)
            )
        return EvalOutcome(
            scores=tuple(scores), findings=tuple(findings), failed_expectations=tuple(failed)
        )


def create_evaluator(project: LoadedProject, *, judges: Judge | None = None) -> CaseEvaluator:
    """The evaluator of ``project``'s runs, with the tools its manifest declares.

    ``judges`` score the ``llm_judge`` expectations; without them those are not evaluated.
    """
    manifest = project.manifest
    tools = {tool.name: tool for tool in manifest.agent.tools}
    plugins = load_plugin_evaluators(project)
    evaluators = DEFAULT_EVALUATORS if plugins is None else (*DEFAULT_EVALUATORS, plugins)
    evaluator = CaseEvaluator(evaluators, tools=tools, settings=manifest.evaluators.detectors)
    return evaluator if judges is None else evaluator.with_judges(judges)
