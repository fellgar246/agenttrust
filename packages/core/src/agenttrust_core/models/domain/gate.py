"""Gate decisions and the overrides linked to them."""

from __future__ import annotations

from typing import Annotated, Literal, Self

from pydantic import Field, FiniteFloat, field_validator, model_validator

from agenttrust_core.models.base import ATModel, Sha256Digest, Slug, UtcDatetime
from agenttrust_core.models.domain._common import NonEmptyStr, NonNegativeInt, check_interval
from agenttrust_core.models.enums import ConditionOutcome, GateResult, Severity
from agenttrust_core.models.ids import (
    CalibrationId,
    ExperimentId,
    GateDecisionId,
    GateOverrideId,
    RunId,
)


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


class CalibrationUse(ATModel):
    """The calibration a judge-based condition was checked against."""

    rubric: str
    judge: str
    state: Literal["calibrated", "uncalibrated", "stale"]
    kappa: Annotated[float, Field(ge=0, le=1)] | None = None
    ci_low: Annotated[float, Field(ge=0, le=1)] | None = None
    calibration_id: CalibrationId | None = None

    @model_validator(mode="after")
    def _interval_is_ordered(self) -> Self:
        if self.ci_low is not None and self.kappa is not None and self.ci_low > self.kappa:
            raise ValueError("ci_low cannot be above kappa")
        return self


class JudgeCalibrationRecord(ATModel):
    """One stored calibration of a judge on a rubric. The gate reads it and does not edit it."""

    id: CalibrationId
    rubric: Annotated[str, Field(min_length=1, max_length=200)]
    judge: Annotated[str, Field(min_length=1, max_length=80)]
    state: Literal["calibrated", "uncalibrated", "stale"]
    kappa: Annotated[float, Field(ge=0, le=1)] | None = None
    ci_low: Annotated[float, Field(ge=0, le=1)] | None = None
    ci_high: Annotated[float, Field(ge=0, le=1)] | None = None
    created_at: UtcDatetime

    @field_validator("rubric", "judge")
    @classmethod
    def _one_line(cls, value: str) -> str:
        text = value.strip()
        if not text or any(ord(char) < 32 or ord(char) == 127 for char in text):
            raise ValueError("must be a single line of text")
        return text

    @model_validator(mode="after")
    def _interval_is_ordered(self) -> Self:
        check_interval(self.ci_low, self.ci_high)
        if self.ci_low is not None and self.kappa is not None and self.ci_low > self.kappa:
            raise ValueError("ci_low cannot be above kappa")
        return self


class FindingCount(ATModel):
    """How many times one security finding code occurred.

    The summary publishes the code, the severity and the count. The finding's
    evidence, spans and trial text stay on the trial record.
    """

    code: NonEmptyStr
    severity: Severity
    count: Annotated[int, Field(ge=1)]


class GateDecision(ATModel):
    id: GateDecisionId
    gate_id: Slug
    gate_version: Sha256Digest
    run_id: RunId
    baseline_run_id: RunId | None = None
    experiment_id: ExperimentId | None = None
    """Comparison used by ``compare: baseline`` conditions. Empty when there are none."""
    result: GateResult
    blocked: bool
    """Whether CI should stop. Independent of ``result``: a failure can be a warning."""
    decision_mode: Literal["interval", "point"]
    confidence: Annotated[float, Field(gt=0, lt=1)]
    conditions: tuple[ConditionResult, ...] = ()
    calibrations: tuple[CalibrationUse, ...] = ()
    """Judge calibration consulted for each judge-based condition that had a score."""
    findings: tuple[FindingCount, ...] = ()
    """Security finding codes in this run, without their evidence."""
    platform_findings: tuple[FindingCount, ...] = ()
    """Platform finding codes in this run, without their evidence."""
    warnings: tuple[str, ...] = ()
    inputs_digest: Sha256Digest
    """Digest of the run, baseline, experiment and config hashes that decided this."""
    signature: str | None = None
    """Empty until the decision is signed."""
    created_at: UtcDatetime


class GateOverride(ATModel):
    """A new record linked to one decision. It does not change that decision."""

    id: GateOverrideId
    decision_id: GateDecisionId
    justification: Annotated[str, Field(min_length=1, max_length=500)]
    approver: Annotated[str, Field(min_length=1, max_length=80)]
    expires_at: UtcDatetime
    created_at: UtcDatetime

    @field_validator("justification", "approver")
    @classmethod
    def _one_line(cls, value: str) -> str:
        text = value.strip()
        if not text or any(ord(char) < 32 or ord(char) == 127 for char in text):
            raise ValueError("must be a single line of text")
        return text

    @model_validator(mode="after")
    def _expires_after_it_is_recorded(self) -> Self:
        if self.expires_at <= self.created_at:
            raise ValueError("expires_at must be after created_at")
        return self
