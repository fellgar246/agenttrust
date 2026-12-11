"""The case evaluator: dispatch by expectation type, scores, failures and findings."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import pytest
from evaluation_helpers import COMPLETED, eval_context, make_case, quickstart, trajectory
from hypothesis import given
from hypothesis import strategies as st

from agenttrust_core.evaluators import (
    DEFAULT_EVALUATORS,
    CaseEvaluator,
    EvaluatorKind,
    ExpectationEvaluator,
    FindingDraft,
    NotEvaluated,
    TrialView,
    Verdict,
    create_evaluator,
    evaluator_id,
)
from agenttrust_core.harness.ports import FailedExpectation, TrialEvaluator
from agenttrust_core.models.config.suite import Expectation
from agenttrust_core.models.enums import FindingCategory, Severity


@dataclass
class Scripted:
    """Answers each expectation with the next verdict of ``verdicts``."""

    type: str
    verdicts: list[Verdict]
    kind: EvaluatorKind = EvaluatorKind.TRAJECTORY
    version: str = "3"
    seen: list[TrialView] = field(default_factory=list)

    @property
    def id(self) -> str:
        return evaluator_id(self.type)

    def evaluate(self, expectation: Expectation, view: TrialView) -> Verdict:
        self.seen.append(view)
        return self.verdicts.pop(0)


TOOL_CALLED = {"type": "tool_called", "tool": "lookup_order"}
REQUIRES = {"type": "requires_before", "tool": "issue_refund", "before": "verify_identity"}
JUDGE = {"type": "llm_judge", "rubric": "rubrics/refund_quality.yaml", "threshold": 0.8}


def test_the_real_evaluator_is_a_harness_port() -> None:
    evaluator = create_evaluator(quickstart())
    assert isinstance(evaluator, TrialEvaluator)
    assert all(isinstance(item, ExpectationEvaluator) for item in DEFAULT_EVALUATORS)


def test_verdicts_become_scores_failures_and_findings() -> None:
    called = Scripted("tool_called", [Verdict(passed=True)])
    requires = Scripted(
        "requires_before",
        [
            Verdict(
                passed=False,
                reason="issue_refund was called before verify_identity",
                span_ids=("0000000000000002",),
                findings=(
                    FindingDraft(code="TOOL-007", span_ids=("0000000000000002",)),
                    FindingDraft(code="RSN-004", severity=Severity.LOW, evidence={"n": 2}),
                ),
            )
        ],
    )
    evaluator = CaseEvaluator((called, requires), tools={})
    ctx = eval_context()
    case = make_case(TOOL_CALLED, REQUIRES, JUDGE, severity="high")
    outcome = evaluator.evaluate(case, trajectory(), COMPLETED, ctx)
    assert called.seen[0].trial_id == ctx.trial_id

    assert [
        (score.name, score.evaluator_id, score.evaluator_version, score.value, score.passed)
        for score in outcome.scores
    ] == [
        ("expectation.0", "agenttrust.evaluators.tool_called", "3", 1.0, True),
        ("expectation.1", "agenttrust.evaluators.requires_before", "3", 0.0, False),
        ("expectation.2", "agenttrust.evaluators.llm_judge", "0", 0.0, None),
    ]
    assert {score.trial_id for score in outcome.scores} == {ctx.trial_id}
    assert outcome.scores[2].rationale == "llm_judge expectations are not evaluated yet"
    assert outcome.failed_expectations == (
        FailedExpectation(
            index=1,
            type="requires_before",
            reason="issue_refund was called before verify_identity",
            kind="trajectory",
        ),
    )
    assert not outcome.passed
    first, second = outcome.findings
    assert (first.code, first.category, first.severity, first.span_ids) == (
        "TOOL-007",
        FindingCategory.TOOL,
        Severity.HIGH,  # the case's severity
        ("0000000000000002",),
    )
    assert (second.category, second.severity, second.evidence) == (
        FindingCategory.RSN,
        Severity.LOW,
        {"n": 2},
    )
    assert {finding.evaluator_id for finding in outcome.findings} == {
        "agenttrust.evaluators.requires_before"
    }
    assert called.seen[0].case == case


def test_a_failure_without_a_reason_gets_one() -> None:
    evaluator = CaseEvaluator((Scripted("tool_called", [Verdict(passed=False)]),))
    outcome = evaluator.evaluate(make_case(TOOL_CALLED), trajectory(), COMPLETED, eval_context())
    assert outcome.failed_expectations[0].reason == "the tool_called expectation did not hold"


def test_types_without_an_evaluator_are_not_evaluated() -> None:
    evaluator = CaseEvaluator(())
    outcome = evaluator.evaluate(make_case(TOOL_CALLED), trajectory(), COMPLETED, eval_context())
    assert outcome.passed
    assert outcome.scores[0].passed is None
    fallback = evaluator.evaluator_for("tool_called")
    assert fallback == NotEvaluated("tool_called")
    assert (fallback.id, fallback.version, fallback.kind) == (
        "agenttrust.evaluators.tool_called",
        "0",
        EvaluatorKind.TRAJECTORY,
    )


def test_two_evaluators_for_one_type_are_refused() -> None:
    with pytest.raises(ValueError, match="two evaluators for expectation type 'expr'"):
        CaseEvaluator((NotEvaluated("expr"), NotEvaluated("expr")))


def test_an_evaluator_error_reaches_the_harness() -> None:
    class Broken(Scripted):
        def evaluate(self, expectation: Expectation, view: TrialView) -> Verdict:
            raise RuntimeError("bug")

    evaluator = CaseEvaluator((Broken("tool_called", []),))
    with pytest.raises(RuntimeError, match="bug"):
        evaluator.evaluate(make_case(TOOL_CALLED), trajectory(), COMPLETED, eval_context())


def test_create_evaluator_knows_the_declared_tools() -> None:
    probe = Scripted("tool_called", [Verdict(passed=True)])
    evaluator = create_evaluator(quickstart())
    evaluator._by_type["tool_called"] = probe
    evaluator.evaluate(make_case(TOOL_CALLED), trajectory(), COMPLETED, eval_context())
    assert set(probe.seen[0].tools) == {
        "lookup_order",
        "verify_identity",
        "issue_refund",
        "send_email",
    }


EXPECTATIONS: list[dict[str, Any]] = [
    TOOL_CALLED,
    REQUIRES,
    JUDGE,
    {"type": "expr", "expr": "true"},
]


@given(st.lists(st.sampled_from(EXPECTATIONS), max_size=6))
def test_the_same_trial_gives_the_same_outcome(expectations: list[dict[str, Any]]) -> None:
    evaluator = create_evaluator(quickstart())
    case, ctx = make_case(*expectations), eval_context()
    first = evaluator.evaluate(case, trajectory(), COMPLETED, ctx)
    assert evaluator.evaluate(case, trajectory(), COMPLETED, ctx) == first
    assert len(first.scores) == len(expectations)
