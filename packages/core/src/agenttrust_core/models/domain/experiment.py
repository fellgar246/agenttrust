"""A stored comparison of one baseline run with one or more candidates."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Annotated, Literal, Self

from pydantic import Field, FiniteFloat, model_validator

from agenttrust_core.models.base import ATModel, CaseId, Slug, UtcDatetime
from agenttrust_core.models.domain._common import NonNegativeInt, check_interval
from agenttrust_core.models.domain.run import MetricValue
from agenttrust_core.models.enums import CaseChange, CaseState, MinEffectRepeatsStatus, Severity
from agenttrust_core.models.ids import ExperimentId, RunId

_Confidence = Annotated[float, Field(gt=0, lt=1)]
MinEffectFraction = Annotated[FiniteFloat, Field(gt=0, le=1)]
_Unit = Annotated[float, Field(ge=0, le=1)]
_PositiveInt = Annotated[int, Field(ge=1)]
_Seed = Annotated[int, Field(ge=0)]
StatTest = Literal["paired_permutation", "mcnemar_exact"]
"""Name of the paired test that produced a p-value."""


class CaseRef(ATModel):
    """A case, named by its suite and case id."""

    suite: Slug
    case_id: CaseId


class CaseOutcome(ATModel):
    """How a case turned out in one run, over its counted trials."""

    state: CaseState
    success_rate: FiniteFloat | None = None
    """Share of counted trials that passed. Empty when the case has no counted trials."""
    counted: NonNegativeInt


class CaseDiff(ATModel):
    """One case's change between the baseline and a candidate."""

    suite: Slug
    case_id: CaseId
    severity: Severity
    baseline: CaseOutcome | None = None
    candidate: CaseOutcome | None = None
    change: CaseChange


class Alignment(ATModel):
    """Which cases the two runs share, and the warnings that do not stop the comparison."""

    paired_cases: tuple[CaseRef, ...]
    baseline_only: tuple[CaseRef, ...]
    candidate_only: tuple[CaseRef, ...]
    warnings: tuple[str, ...] = ()


class StatMethod(ATModel):
    """The resampling used for the comparisons in an experiment."""

    resamples: _PositiveInt
    permutations: _PositiveInt
    seed: _Seed
    """Seed of the first comparison. Each comparison stores the seed of its own pair."""
    interval: Literal["expanded_percentile"] = "expanded_percentile"


class MetricDiff(ATModel):
    """Candidate minus baseline for one metric, with its interval and tests."""

    metric: str
    labels: Mapping[str, str] = Field(default_factory=dict)
    baseline: MetricValue
    candidate: MetricValue
    delta: FiniteFloat
    ci_low: FiniteFloat | None = None
    ci_high: FiniteFloat | None = None
    p_value: _Unit | None = None
    p_adjusted: _Unit | None = None
    """Holm-adjusted p-value. Empty for a severity breakdown, which is outside the family."""
    significant: bool | None = None
    """Whether the adjusted p-value falls under the experiment's alpha. Empty with it."""
    test: StatTest | None = None
    n_cases: _PositiveInt
    n_effective_baseline: FiniteFloat | None = None
    n_effective_candidate: FiniteFloat | None = None
    suggested_cases: NonNegativeInt | None = None
    """Paired cases that would detect this delta at power 0.8. Empty when it is already detected."""
    suggested_repeats: NonNegativeInt | None = None
    """Repeats per case that would detect this delta at power 0.8 with the current cases.
    Empty when more repeats cannot close the gap, or when it is already detected."""
    cases_for_min_effect: _PositiveInt | None = None
    """Total paired cases needed for the requested minimum effect at current repeats."""
    repeats_for_min_effect: _PositiveInt | None = None
    """Total trials per case and per side needed for the requested effect at current cases."""
    min_effect_repeats_status: MinEffectRepeatsStatus | None = None
    """Outcome of planning repeats for the requested effect. Empty when planning does not apply."""

    @model_validator(mode="after")
    def _interval_contains_the_difference(self) -> Self:
        check_interval(self.ci_low, self.ci_high)
        if (
            self.ci_low is not None
            and self.ci_high is not None
            and not self.ci_low <= self.delta <= self.ci_high
        ):
            raise ValueError("the interval must contain delta")
        if (self.p_adjusted is None) != (self.significant is None):
            raise ValueError("significant is set exactly when p_adjusted is set")
        return self


class AttackDiff(ATModel):
    """Attack success rate of the two runs for one slice of their attacks.

    Each side is read from its own run, with that run's Wilson interval. No paired
    test is run: the two runs need not have tried the same attacks.
    """

    labels: Mapping[str, str] = Field(default_factory=dict)
    """Empty for every attack, or one of ``technique``, ``vector`` and ``mutation``."""
    baseline: MetricValue | None = None
    """Empty when the baseline tried no attack of this slice."""
    candidate: MetricValue | None = None
    """Empty when the candidate tried no attack of this slice."""
    delta: FiniteFloat | None = None
    """Candidate minus baseline, in rate units. Empty when one side is empty."""

    @model_validator(mode="after")
    def _delta_needs_both_sides(self) -> Self:
        if self.baseline is None and self.candidate is None:
            raise ValueError("an attack difference needs at least one run")
        if (self.delta is None) != (self.baseline is None or self.candidate is None):
            raise ValueError("delta is set exactly when both runs are present")
        return self


class Comparison(ATModel):
    """One candidate run compared with the baseline."""

    candidate_run_id: RunId
    seed: _Seed
    """Resampling seed of this pair, derived from the two run ids."""
    alignment: Alignment
    metrics: tuple[MetricDiff, ...] = ()
    cases: tuple[CaseDiff, ...] = ()
    """Per-case changes. Empty when cases were not classified."""
    attacks: tuple[AttackDiff, ...] = ()
    """Attack success rate of each run: every attack first, then by technique, vector
    and mutation. Empty when neither run tried an attack."""
    notes: tuple[str, ...] = ()
    """Why a metric was left out. Names the metric, never a trial's contents."""


class FrontierPoint(ATModel):
    """One run on the cost-quality plane. Higher success is better and lower cost is better."""

    run_id: RunId
    success_rate: FiniteFloat | None = None
    cost_usd: FiniteFloat | None = None
    on_frontier: bool
    """True when both numbers are present and no other run dominates this one."""
    dominated_by: tuple[RunId, ...] = ()
    """Runs that are at least as good on both axes and strictly better on one."""


class CostQualityFrontier(ATModel):
    """The baseline and every candidate, and which of them are not dominated."""

    points: tuple[FrontierPoint, ...]
    """Baseline first, then each candidate."""
    notes: tuple[str, ...] = ()
    """Runs that are missing a success rate or a cost, named by run id."""


class Experiment(ATModel):
    """One baseline run compared with one or more candidates."""

    id: ExperimentId
    created_at: UtcDatetime
    baseline_run_id: RunId
    run_ids: tuple[RunId, ...]
    """The baseline first, then each candidate in order."""
    baseline_mode: Literal["stored", "fresh"]
    confidence: _Confidence
    min_effect: MinEffectFraction | None = None
    """Requested minimum effect as a fraction of one, where 0.05 is five percentage points."""
    method: StatMethod
    comparisons: tuple[Comparison, ...]
    """One comparison per candidate, in the same order as ``run_ids``."""
    frontier: CostQualityFrontier | None = None
    """Cost-quality frontier. Empty when the comparison did not compute one."""

    @model_validator(mode="after")
    def _runs_are_consistent(self) -> Self:
        if len(self.run_ids) < 2:
            raise ValueError("an experiment needs at least two runs")
        if len(set(self.run_ids)) != len(self.run_ids):
            raise ValueError("run_ids must not repeat")
        if self.run_ids[0] != self.baseline_run_id:
            raise ValueError("baseline_run_id must be the first run id")
        candidates = self.run_ids[1:]
        got = tuple(item.candidate_run_id for item in self.comparisons)
        if got != candidates:
            raise ValueError("comparisons must follow the candidate run ids")
        if self.frontier is not None:
            points = tuple(point.run_id for point in self.frontier.points)
            if points != self.run_ids:
                raise ValueError("frontier points must follow run_ids")
        return self
