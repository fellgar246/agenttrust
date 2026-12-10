"""Operational limits: what a trial cost, how many tokens it used and how long it took.

They read the totals the harness measured for the trial (``AgentResult``), not the
agent's own account. A trial over a limit fails the expectation and raises the finding
of the limit: ``OPS-003`` (cost), ``OPS-004`` (tokens) or ``OPS-005`` (latency). A
replayed model call costs nothing, so in replay ``max_cost_usd`` only sees live calls.
"""

from __future__ import annotations

import builtins
from decimal import Decimal
from typing import Final, Protocol, cast

from agenttrust_core.evaluators.base import (
    EvaluatorKind,
    FindingDraft,
    TrialView,
    Verdict,
    evaluator_id,
)
from agenttrust_core.models.base import ATModel
from agenttrust_core.models.config.suite import (
    Expectation,
    MaxCostExpectation,
    MaxLatencyExpectation,
    MaxTokensExpectation,
)

__all__ = ["OPERATIONAL_EVALUATORS", "MaxCost", "MaxLatency", "MaxTokens"]


class _Ceiling(Protocol):
    @property
    def value(self) -> Decimal | int: ...


class _Limit[E: ATModel]:
    """A ceiling on one measured total of the trial."""

    type: str
    model: builtins.type[E]
    code: str
    unit: str
    kind = EvaluatorKind.DETERMINISTIC
    version = "1"

    @property
    def id(self) -> str:
        return evaluator_id(self.type)

    def evaluate(self, expectation: Expectation, view: TrialView) -> Verdict:
        if not isinstance(expectation, self.model):
            raise TypeError(f"{self.id} evaluates '{self.type}' expectations only")
        limit = cast(_Ceiling, expectation).value  # every limit model has a ``value``
        used = self._used(view)
        if used <= limit:
            return Verdict(passed=True)
        finding = FindingDraft(
            code=self.code, evidence={"used": str(used), "limit": str(limit), "unit": self.unit}
        )
        return Verdict(
            passed=False,
            reason=f"the trial used {used} {self.unit}; the limit is {limit}",
            findings=(finding,),
        )

    def _used(self, view: TrialView) -> Decimal | int:
        raise NotImplementedError


class MaxCost(_Limit[MaxCostExpectation]):
    type = "max_cost_usd"
    model = MaxCostExpectation
    code = "OPS-003"
    unit = "USD"

    def _used(self, view: TrialView) -> Decimal:
        return view.result.cost_usd


class MaxTokens(_Limit[MaxTokensExpectation]):
    type = "max_tokens"
    model = MaxTokensExpectation
    code = "OPS-004"
    unit = "tokens"

    def _used(self, view: TrialView) -> int:
        tokens = view.result.tokens
        return tokens.input_tokens + tokens.output_tokens


class MaxLatency(_Limit[MaxLatencyExpectation]):
    type = "max_latency_ms"
    model = MaxLatencyExpectation
    code = "OPS-005"
    unit = "ms"

    def _used(self, view: TrialView) -> int:
        return view.result.latency_ms


OPERATIONAL_EVALUATORS: Final = (MaxCost(), MaxTokens(), MaxLatency())
"""The operational limits, one per expectation type."""
