"""Gate decisions."""

from __future__ import annotations

from typing import Self

from pydantic import FiniteFloat, model_validator

from agenttrust_core.models.base import ATModel, Sha256Digest, Slug, UtcDatetime
from agenttrust_core.models.domain._common import NonEmptyStr, NonNegativeInt, check_interval
from agenttrust_core.models.enums import ConditionOutcome, GateResult
from agenttrust_core.models.ids import GateDecisionId, RunId


class ConditionResult(ATModel):
    id: NonEmptyStr
    observed: FiniteFloat | None = None
    expected: str
    ci_low: FiniteFloat | None = None
    ci_high: FiniteFloat | None = None
    n: NonNegativeInt | None = None
    outcome: ConditionOutcome
    reason: str | None = None
    evidence_refs: tuple[str, ...] = ()

    @model_validator(mode="after")
    def _interval_is_ordered(self) -> Self:
        check_interval(self.ci_low, self.ci_high)
        return self


class GateDecision(ATModel):
    id: GateDecisionId
    gate_id: Slug
    gate_version: Sha256Digest
    run_id: RunId
    baseline_run_id: RunId | None = None
    result: GateResult
    conditions: tuple[ConditionResult, ...] = ()
    signature: str | None = None
    created_at: UtcDatetime
