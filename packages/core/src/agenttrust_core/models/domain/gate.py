"""Experiments (run comparisons) and gate decisions."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Self

from pydantic import Field, FiniteFloat, model_validator

from agenttrust_core.models.base import (
    ATModel,
    JsonValue,
    Sha256Digest,
    Slug,
    UtcDatetime,
)
from agenttrust_core.models.domain._common import NonEmptyStr, NonNegativeInt, check_interval
from agenttrust_core.models.enums import (
    ConditionOutcome,
    GateResult,
)
from agenttrust_core.models.ids import ExperimentId, GateDecisionId, RunId


class Experiment(ATModel):
    """Comparison of two or more runs against a baseline (statistics are defined later)."""

    id: ExperimentId
    run_ids: tuple[RunId, ...]
    baseline_run_id: RunId
    metrics_diff: Mapping[str, JsonValue] = Field(default_factory=dict)
    per_case_diff: tuple[JsonValue, ...] = ()
    stat_tests: Mapping[str, JsonValue] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _runs_are_consistent(self) -> Self:
        if len(self.run_ids) < 2:
            raise ValueError("an experiment needs at least two runs")
        if len(set(self.run_ids)) != len(self.run_ids):
            raise ValueError("run_ids must not repeat")
        if self.baseline_run_id not in self.run_ids:
            raise ValueError("baseline_run_id must be one of run_ids")
        return self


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
