"""Quality gates (``gates/*.yaml``)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Annotated, Any, Final, Literal, Self

from pydantic import (
    AfterValidator,
    BeforeValidator,
    Discriminator,
    Field,
    StringConstraints,
    Tag,
    WithJsonSchema,
    model_validator,
)

from agenttrust_core.models.base import ATModel, NonEmptyTuple, RelPath, Slug
from agenttrust_core.models.config.common import SchemaVersion
from agenttrust_core.models.enums import Severity
from agenttrust_core.models.ids import ID_PATTERNS
from agenttrust_core.models.metrics import (
    PLUGIN_METRIC_PATTERN,
    STANDARD_METRICS,
    check_metric_name,
)

__all__ = [
    "BASELINE_PATTERN",
    "BaselineCondition",
    "ComparisonOp",
    "GateCondition",
    "GateFile",
    "InconclusivePolicy",
    "JudgeCalibration",
    "ThresholdCondition",
    "ZeroToleranceCondition",
]

_TAG_REF: Final = r"tag:[a-z0-9][a-z0-9._-]*"
_RUN_REF: Final = rf"run:{ID_PATTERNS['run'][1:-1]}"
_BRANCH_REF: Final = r"branch:[A-Za-z0-9][A-Za-z0-9._/-]*@latest"
BASELINE_PATTERN: Final = rf"^({_TAG_REF}|{_RUN_REF}|{_BRANCH_REF})$"
"""``tag:<name>``, ``run:<run id>`` or ``branch:<name>@latest``."""

ComparisonOp = Literal["==", "!=", "<", "<=", ">", ">="]
MetricName = Annotated[
    str,
    AfterValidator(check_metric_name),
    # Listing the standard names lets editors autocomplete them.
    WithJsonSchema(
        {
            "type": "string",
            "anyOf": [{"enum": sorted(STANDARD_METRICS)}, {"pattern": PLUGIN_METRIC_PATTERN}],
        }
    ),
]
_Probability = Annotated[float, Field(gt=0, lt=1)]


class _ConditionBase(ATModel):
    id: Slug
    metric: MetricName
    """A standard metric name, or an ``x-`` prefixed plugin metric."""
    suite: Slug | None = None
    campaign: Slug | None = None
    severity: Severity | None = None
    """Severity of the finding, violation or attack being counted."""
    case_severity: Severity | None = None
    """Only cases with this severity."""
    rubric: RelPath | None = None
    """For judge-based metrics: the rubric the judge scored against."""


class ZeroToleranceCondition(_ConditionBase):
    """Fails if the metric is above zero in any trial."""

    type: Literal["zero_tolerance"]


class ThresholdCondition(_ConditionBase):
    """Compares the metric against a fixed value."""

    op: ComparisonOp
    value: float


class BaselineCondition(_ConditionBase):
    """Compares the metric against the gate's baseline run."""

    compare: Literal["baseline"]
    max_regression: Annotated[float, Field(ge=0)]
    significance: _Probability = 0.05
    on_not_significant: Literal["pass", "warn", "fail"] = "warn"


# Keys that identify each form. A condition must use the keys of exactly one form.
_FORM_KEYS: Final[Mapping[str, frozenset[str]]] = {
    "zero_tolerance": frozenset({"type"}),
    "threshold": frozenset({"op", "value"}),
    "baseline": frozenset({"compare", "max_regression", "significance", "on_not_significant"}),
}
_FORM_HELP: Final = (
    "'type: zero_tolerance', 'op' + 'value', or 'compare: baseline' + 'max_regression'"
)
_FORM_CLASSES: Final[Mapping[str, type[_ConditionBase]]] = {
    "zero_tolerance": ZeroToleranceCondition,
    "threshold": ThresholdCondition,
    "baseline": BaselineCondition,
}


def _forms_used(data: Mapping[str, Any]) -> list[str]:
    return [form for form, keys in _FORM_KEYS.items() if keys & data.keys()]


def _check_single_form(data: Any) -> Any:
    if not isinstance(data, Mapping):
        return data
    forms = _forms_used(data)
    if not forms:
        raise ValueError(f"a condition needs one of {_FORM_HELP}")
    if len(forms) > 1:
        keys = sorted(set().union(*(_FORM_KEYS[form] & data.keys() for form in forms)))
        raise ValueError(
            f"a condition must use exactly one of {_FORM_HELP}; "
            f"found keys from several: {', '.join(keys)}"
        )
    return data


def _condition_form(data: Any) -> str | None:
    if isinstance(data, Mapping):
        return _forms_used(data)[0]  # _check_single_form already ran
    for form, cls in _FORM_CLASSES.items():
        if isinstance(data, cls):
            return form
    return None


GateCondition = Annotated[
    Annotated[ZeroToleranceCondition, Tag("zero_tolerance")]
    | Annotated[ThresholdCondition, Tag("threshold")]
    | Annotated[BaselineCondition, Tag("baseline")],
    Discriminator(_condition_form),
    BeforeValidator(_check_single_form),
]
"""One gate condition, in exactly one of three forms."""


class InconclusivePolicy(ATModel):
    """What to do when the confidence interval is too wide to decide."""

    action: Literal["rerun", "none"] = "rerun"
    max_extra_trials: Annotated[int, Field(ge=0)] = 200
    then: Literal["block", "warn"] = "block"
    """Outcome if the result is still inconclusive after the reruns."""


class JudgeCalibration(ATModel):
    """Requirements on LLM judges used by judge-based conditions."""

    min_kappa: Annotated[float, Field(ge=0, le=1)] = 0.6
    use_ci_lower_bound: bool = True
    """Require the lower bound of the kappa confidence interval to reach ``min_kappa``."""
    on_uncalibrated_judge: Literal["warn", "fail", "ignore"] = "warn"


class GateFile(ATModel):
    version: SchemaVersion
    gate: Slug
    baseline: Annotated[str, StringConstraints(pattern=BASELINE_PATTERN)] | None = None
    baseline_mode: Literal["fresh", "stored"] = "fresh"
    """``fresh`` re-runs the baseline paired with the candidate; ``stored`` reuses its results."""
    max_baseline_age_days: Annotated[int, Field(ge=0)] = 7
    """A stored baseline older than this, measured from its start, is warned about."""
    decision_mode: Literal["interval", "point"] = "interval"
    """``point`` ignores confidence intervals; meant for local development only."""
    confidence: _Probability = 0.95
    on_fail: Literal["block", "warn"] = "block"
    on_inconclusive: InconclusivePolicy = Field(default_factory=InconclusivePolicy)
    conditions: NonEmptyTuple[GateCondition]
    requires: tuple[Slug, ...] = ()
    """Gates that are decided on the same run first. One that blocks fails this gate."""
    judge_calibration: JudgeCalibration | None = None

    @model_validator(mode="after")
    def _condition_ids_are_unique(self) -> Self:
        seen: set[str] = set()
        for condition in self.conditions:
            if condition.id in seen:
                raise ValueError(f"condition id '{condition.id}' is used more than once")
            seen.add(condition.id)
        return self

    @model_validator(mode="after")
    def _baseline_conditions_need_a_baseline(self) -> Self:
        if self.baseline is not None:
            return self
        for condition in self.conditions:
            if isinstance(condition, BaselineCondition):
                raise ValueError(
                    f"condition '{condition.id}' compares against the baseline, "
                    "but the gate sets no 'baseline'"
                )
        return self

    @model_validator(mode="after")
    def _requirements_name_other_gates_once(self) -> Self:
        seen: set[str] = set()
        for name in self.requires:
            if name == self.gate:
                raise ValueError(f"gate '{self.gate}' cannot require itself")
            if name in seen:
                raise ValueError(f"gate '{self.gate}' requires '{name}' more than once")
            seen.add(name)
        return self
