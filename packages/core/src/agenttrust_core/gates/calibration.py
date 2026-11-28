"""Whether a judge-based condition may be trusted.

A ``judge_score`` condition with a score consults the newest stored calibration of
the project's default judge on that rubric. ``warn`` reports the score and does
not block. ``fail`` blocks. ``ignore`` leaves the score's own outcome. A condition
with no score stays skipped.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from agenttrust_core.models.config.common import ModelConfig
from agenttrust_core.models.config.gate import GateCondition, JudgeCalibration
from agenttrust_core.models.domain import CalibrationUse, ConditionResult, JudgeCalibrationRecord
from agenttrust_core.models.enums import ConditionOutcome
from agenttrust_core.models.metrics import StandardMetric

__all__ = ["apply_judge_calibration", "default_judge_name"]

_JUDGE_METRIC = StandardMetric.JUDGE_SCORE.value


def default_judge_name(judges: Mapping[str, ModelConfig]) -> str | None:
    """The name of the project's ``default`` judge, or ``None`` when it has none."""
    model = judges.get("default")
    if model is None:
        return None
    return model.name


def apply_judge_calibration(
    result: ConditionResult,
    condition: GateCondition,
    *,
    judge: str | None,
    policy: JudgeCalibration,
    records: Sequence[JudgeCalibrationRecord],
) -> tuple[ConditionResult, CalibrationUse | None]:
    """Apply ``policy`` when this condition's score comes from an untrusted judge.

    Returns the condition unchanged, and no use, when it is not ``judge_score`` or
    it was skipped for lack of data.
    """
    if condition.metric != _JUDGE_METRIC or result.outcome is ConditionOutcome.SKIPPED:
        return result, None
    rubric = condition.rubric or ""
    record = _newest(records, judge=judge, rubric=rubric)
    use = _use(rubric, judge, record)
    if policy.on_uncalibrated_judge == "ignore" or _acceptable(record, policy, rubric):
        return result, use
    note = _reason(policy, rubric, judge, record)
    outcome = (
        ConditionOutcome.FAIL if policy.on_uncalibrated_judge == "fail" else ConditionOutcome.WARN
    )
    reason = f"{result.reason}; {note}" if result.reason else note
    return result.model_copy(update={"outcome": outcome, "reason": reason}), use


def _newest(
    records: Sequence[JudgeCalibrationRecord], *, judge: str | None, rubric: str
) -> JudgeCalibrationRecord | None:
    if judge is None or not rubric:
        return None
    matches = [record for record in records if record.judge == judge and record.rubric == rubric]
    if not matches:
        return None
    return max(matches, key=lambda record: record.id)


def _acceptable(
    record: JudgeCalibrationRecord | None, policy: JudgeCalibration, rubric: str
) -> bool:
    if record is None or not rubric or record.state != "calibrated":
        return False
    if policy.use_ci_lower_bound:
        return record.ci_low is not None and record.ci_low >= policy.min_kappa
    return record.kappa is not None and record.kappa >= policy.min_kappa


def _use(rubric: str, judge: str | None, record: JudgeCalibrationRecord | None) -> CalibrationUse:
    if record is None:
        return CalibrationUse(rubric=rubric, judge=judge or "", state="uncalibrated")
    return CalibrationUse(
        rubric=record.rubric,
        judge=record.judge,
        state=record.state,
        kappa=record.kappa,
        ci_low=record.ci_low,
        calibration_id=record.id,
    )


def _reason(
    policy: JudgeCalibration,
    rubric: str,
    judge: str | None,
    record: JudgeCalibrationRecord | None,
) -> str:
    if not rubric:
        return "judge_score names no rubric, so its calibration cannot be checked"
    if judge is None:
        return "the project names no default judge"
    if record is None:
        return f"no calibration for judge {judge} on {rubric}"
    if record.state == "stale":
        return f"judge calibration for {rubric} is stale"
    if record.state != "calibrated":
        return f"judge calibration for {rubric} is uncalibrated"
    if policy.use_ci_lower_bound:
        bound = "none" if record.ci_low is None else _number(record.ci_low)
        return f"kappa lower bound {bound} for {rubric} is below {_number(policy.min_kappa)}"
    point = "none" if record.kappa is None else _number(record.kappa)
    return f"kappa {point} for {rubric} is below {_number(policy.min_kappa)}"


def _number(value: float) -> str:
    if value == int(value):
        return str(int(value))
    return format(value, ".12g")
