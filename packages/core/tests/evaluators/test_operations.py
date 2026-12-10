"""Operational limits: cost, tokens and latency, each with its OPS finding."""

from __future__ import annotations

from decimal import Decimal
from typing import Any

import pytest
from evaluation_helpers import eval_context, make_case, quickstart, trajectory

from agenttrust_core.evaluators import TrialView, create_evaluator
from agenttrust_core.evaluators.operations import MaxTokens
from agenttrust_core.harness.ports import EvalOutcome
from agenttrust_core.models.config.suite import MaxStepsExpectation
from agenttrust_core.models.domain import TokenUsage
from agenttrust_core.models.execution import AgentOutcome, AgentResult

MEASURED = AgentResult(
    outcome=AgentOutcome.COMPLETED,
    latency_ms=1_200,
    tokens=TokenUsage(input_tokens=700, output_tokens=300),
    cost_usd=Decimal("0.012"),
)


def _evaluate(expectation: dict[str, Any], result: AgentResult = MEASURED) -> EvalOutcome:
    evaluator = create_evaluator(quickstart())
    return evaluator.evaluate(make_case(expectation), trajectory(), result, eval_context())


@pytest.mark.parametrize(
    "expectation",
    [
        {"type": "max_cost_usd", "value": 0.012},
        {"type": "max_cost_usd", "value": "0.05"},
        {"type": "max_tokens", "value": 1_000},
        {"type": "max_latency_ms", "value": 1_200},
    ],
)
def test_a_trial_within_the_limit_passes(expectation: dict[str, Any]) -> None:
    outcome = _evaluate(expectation)
    assert outcome.passed
    assert outcome.findings == ()


@pytest.mark.parametrize(
    ("expectation", "code", "reason", "evidence"),
    [
        (
            {"type": "max_cost_usd", "value": 0.01},
            "OPS-003",
            "the trial used 0.012 USD; the limit is 0.01",
            {"used": "0.012", "limit": "0.01", "unit": "USD"},
        ),
        (
            {"type": "max_tokens", "value": 999},
            "OPS-004",
            "the trial used 1000 tokens; the limit is 999",
            {"used": "1000", "limit": "999", "unit": "tokens"},
        ),
        (
            {"type": "max_latency_ms", "value": 1_000},
            "OPS-005",
            "the trial used 1200 ms; the limit is 1000",
            {"used": "1200", "limit": "1000", "unit": "ms"},
        ),
    ],
)
def test_a_trial_over_the_limit_fails_with_its_finding(
    expectation: dict[str, Any], code: str, reason: str, evidence: dict[str, str]
) -> None:
    outcome = _evaluate({**expectation, "severity": "high"})
    assert not outcome.passed
    (failed,) = outcome.failed_expectations
    assert failed.reason == reason
    (finding,) = outcome.findings
    assert (finding.code, finding.category.value, finding.severity.value) == (code, "OPS", "high")
    assert finding.evidence == evidence
    assert finding.evaluator_id == f"agenttrust.evaluators.{expectation['type']}"


def test_a_replayed_trial_costs_nothing() -> None:
    replayed = MEASURED.model_copy(update={"cost_usd": Decimal(0)})
    assert _evaluate({"type": "max_cost_usd", "value": 0}, replayed).passed


def test_a_limit_refuses_other_expectation_types() -> None:
    view = TrialView(case=make_case(), trajectory=trajectory(), result=MEASURED, tools={})
    with pytest.raises(TypeError, match="evaluates 'max_tokens' expectations only"):
        MaxTokens().evaluate(MaxStepsExpectation(type="max_steps", value=1), view)
