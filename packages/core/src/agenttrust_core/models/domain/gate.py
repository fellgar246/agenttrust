"""Gate decisions and the overrides linked to them."""

from __future__ import annotations

from decimal import Decimal
from typing import Annotated, Literal, Self

from pydantic import Field, FiniteFloat, field_validator, model_validator
from pydantic.json_schema import SkipJsonSchema

from agenttrust_core.models.base import ATModel, Money, Sha256Digest, Slug, UtcDatetime
from agenttrust_core.models.domain._common import NonEmptyStr, NonNegativeInt, check_interval
from agenttrust_core.models.domain.experiment import CaseRef
from agenttrust_core.models.enums import ConditionOutcome, GateResult, Severity
from agenttrust_core.models.ids import (
    CalibrationId,
    ExperimentId,
    GateDecisionId,
    GateOverrideId,
    RunId,
)

RerunStop = Literal[
    "decided",
    "max_extra_trials",
    "budget_exhausted",
    "cassette_missing",
    "trial_error",
    "not_rerunnable",
    "quarantine_conflict",
    "cancelled",
]
"""Why a gate rerun stopped adding trials to a condition."""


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
    quarantined_cases_excluded: NonNegativeInt = 0
    """Number of matched cases excluded by the quarantine."""
    rerun_stop: RerunStop | None = None
    """Why a rerun stopped changing this condition. Empty when the condition was not rerun."""
    extra_trials: NonNegativeInt = 0
    """Trials the rerun added for this condition, including ones that did not count."""
    extra_rounds: NonNegativeInt = 0
    """Extra rounds after the original run. A round is one new trial on every case."""

    @model_validator(mode="after")
    def _interval_is_ordered(self) -> Self:
        check_interval(self.ci_low, self.ci_high)
        return self


_Kappa = Annotated[float, Field(ge=-1, le=1)]
"""Cohen's kappa is negative when the judge and the labels disagree more than chance."""


class CalibrationUse(ATModel):
    """The calibration a judge-based condition was checked against."""

    rubric: str
    judge: str
    """The judge's name in the project, such as ``default``, not the model's name."""
    state: Literal["calibrated", "uncalibrated", "stale"]
    kappa: _Kappa | None = None
    ci_low: _Kappa | None = None
    ci_high: _Kappa | None = None
    calibration_id: CalibrationId | None = None
    reason: Literal["insufficient_labels", "low_agreement", "undefined_kappa"] | None = None
    """Why an uncalibrated judge is uncalibrated. Empty when the record is missing or calibrated."""
    changed: tuple[Literal["rubric", "model", "dataset"], ...] = ()
    """Which of the rubric, the configured model and the label dataset no longer match.
    Empty unless ``state`` is ``stale``."""
    condition_id: str | None = None
    """The gate condition this calibration was consulted for. Empty in a run report."""

    @model_validator(mode="after")
    def _interval_is_ordered(self) -> Self:
        check_interval(self.ci_low, self.ci_high)
        if self.kappa is not None and self.ci_low is not None and self.ci_low > self.kappa:
            raise ValueError("ci_low cannot be above kappa")
        if self.kappa is not None and self.ci_high is not None and self.ci_high < self.kappa:
            raise ValueError("ci_high cannot be below kappa")
        return self


class JudgeCalibrationRecord(ATModel):
    """One stored calibration of a judge on a rubric. The gate reads it and does not edit it.

    ``judge`` is the judge's name in the project (``judges.default``). ``judge_model`` is
    the model name configured for that judge. ``stale`` is derived when those, the rubric
    or the label dataset no longer match, and is never stored.
    """

    id: CalibrationId
    rubric: Annotated[str, Field(min_length=1, max_length=200)]
    judge: Annotated[str, Field(min_length=1, max_length=80)]
    """The judge's name in the project, such as ``default``."""
    state: Literal["calibrated", "uncalibrated", "stale"]
    """``calibrated`` or ``uncalibrated`` as stored. ``stale`` is filled in when reading."""
    kappa: _Kappa | None = None
    ci_low: _Kappa | None = None
    ci_high: _Kappa | None = None
    created_at: UtcDatetime
    rubric_hash: Sha256Digest | None = None
    """Hash of the rubric this calibration was run against."""
    judge_model: Annotated[str, Field(min_length=1, max_length=200)] | None = None
    """The model name configured for ``judge`` when this calibration was run."""
    dataset_hash: Sha256Digest | None = None
    """Hash of the label dataset this calibration was run against."""
    examples: NonNegativeInt | None = None
    """Labeled examples the judge answered.

    An example with no verdict, and one the judge did not answer, are not included.
    """
    reason: Literal["insufficient_labels", "low_agreement", "undefined_kappa"] | None = None
    """Why ``state`` is ``uncalibrated``. Empty when the judge is calibrated."""
    changed: SkipJsonSchema[tuple[Literal["rubric", "model", "dataset"], ...]] = Field(
        default=(), exclude=True
    )
    """Filled in when this record is read and a stored hash no longer matches. Not written."""

    @field_validator("rubric", "judge", "judge_model")
    @classmethod
    def _one_line(cls, value: str | None) -> str | None:
        if value is None:
            return None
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
    quarantine_exclusions: tuple[CaseRef, ...] = ()
    """Cases excluded from one or more conditions on this decision."""
    extension_run_id: RunId | None = None
    """The run that holds the extra trials. Empty when the check added none."""
    extra_trials: NonNegativeInt = 0
    """Trials in ``extension_run_id``. Zero when there is no extension."""
    extra_cost_usd: Money = Decimal(0)
    """What those trials cost, agents and judges together."""
    inputs_digest: Sha256Digest
    """Digest of the run, baseline, experiment and config hashes that decided this."""
    signature: str | None = None
    """An optional authentication tag over the canonical decision JSON."""
    created_at: UtcDatetime

    @property
    def signature_status(self) -> Literal["signed", "unsigned"]:
        """Whether a signature is present. Authenticity requires verification."""
        return "unsigned" if self.signature is None else "signed"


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
