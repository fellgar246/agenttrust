"""Whether a judge-based condition may be trusted.

A ``judge_score`` condition with a score consults the newest stored calibration of
the project's default judge on that rubric. ``warn`` reports the score and does
not block. ``fail`` blocks. ``ignore`` leaves the score's own outcome. A condition
with no score stays skipped.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Final, Literal

from agenttrust_core.config.hashing import HashKind, config_hash
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.models.config.common import ModelConfig
from agenttrust_core.models.config.gate import GateCondition, JudgeCalibration
from agenttrust_core.models.domain import CalibrationUse, ConditionResult, JudgeCalibrationRecord
from agenttrust_core.models.enums import ConditionOutcome
from agenttrust_core.models.metrics import StandardMetric
from agenttrust_core.reporting.calibration_status import calibration_warning

__all__ = [
    "apply_judge_calibration",
    "calibration_use",
    "default_judge_name",
    "newest_calibration",
    "observe_records",
]

_Changed = Literal["rubric", "model", "dataset"]
_PARTS: Final[tuple[_Changed, _Changed, _Changed]] = ("rubric", "model", "dataset")

_JUDGE_METRIC = StandardMetric.JUDGE_SCORE.value


def default_judge_name(judges: Mapping[str, ModelConfig]) -> str | None:
    """The project's ``default`` judge, or ``None`` when ``judges`` has no ``default``.

    This is the name under ``judges`` in the manifest, not the model's name. A
    calibration record stores that model name separately, as ``judge_model``.
    """
    if "default" not in judges:
        return None
    return "default"


def observe_records(
    project: LoadedProject, records: Sequence[JudgeCalibrationRecord]
) -> tuple[JudgeCalibrationRecord, ...]:
    """The calibrations a reader should trust.

    ``stale`` is never stored. A record that remembers the rubric hash, the
    configured model and the label dataset is ``stale`` when any of those differ
    from the project now, and ``changed`` names which of the three differ. The model
    compared is the name configured for the judge, the same name the judge's cache
    key uses. A record stored before those fields existed keeps the state it was
    written with.
    """
    return tuple(_observe(project, record) for record in records)


def _observe(project: LoadedProject, record: JudgeCalibrationRecord) -> JudgeCalibrationRecord:
    if record.rubric_hash is None:
        return record
    current = (
        _rubric_hash(project, record.rubric),
        _configured_model(project, record.judge),
        _dataset_hash(project, record.rubric),
    )
    stored = (record.rubric_hash, record.judge_model, record.dataset_hash)
    if current == stored:
        return record
    return record.model_copy(update={"state": "stale", "changed": _which_changed(current, stored)})


def _which_changed(
    current: tuple[str | None, str | None, str | None],
    stored: tuple[str | None, str | None, str | None],
) -> tuple[_Changed, ...]:
    return tuple(
        part for part, left, right in zip(_PARTS, current, stored, strict=True) if left != right
    )


def _rubric_hash(project: LoadedProject, rubric: str) -> str | None:
    loaded = project.rubrics.get(rubric)
    if loaded is None:
        return None
    return config_hash(HashKind.RUBRIC, loaded.model)


def _configured_model(project: LoadedProject, judge: str) -> str | None:
    model = project.manifest.judges.get(judge)
    if model is None:
        return None
    return model.name


def _dataset_hash(project: LoadedProject, rubric: str) -> str | None:
    matches = [
        loaded.model for loaded in project.calibrations.values() if loaded.model.rubric == rubric
    ]
    if len(matches) != 1:
        return None
    return config_hash(HashKind.CALIBRATION, matches[0])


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
    record = newest_calibration(records, judge=judge, rubric=rubric)
    use = calibration_use(rubric, judge, record, condition_id=condition.id)
    if policy.on_uncalibrated_judge == "ignore" or _acceptable(record, policy, rubric):
        return result, use
    note = _reason(policy, rubric, judge, record)
    outcome = (
        ConditionOutcome.FAIL if policy.on_uncalibrated_judge == "fail" else ConditionOutcome.WARN
    )
    reason = f"{result.reason}; {note}" if result.reason else note
    return result.model_copy(update={"outcome": outcome, "reason": reason}), use


def newest_calibration(
    records: Sequence[JudgeCalibrationRecord], *, judge: str | None, rubric: str
) -> JudgeCalibrationRecord | None:
    """The newest stored calibration of ``judge`` on ``rubric``, or ``None``."""
    return _newest(records, judge=judge, rubric=rubric)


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


def calibration_use(
    rubric: str,
    judge: str | None,
    record: JudgeCalibrationRecord | None,
    *,
    condition_id: str | None = None,
) -> CalibrationUse:
    """The calibration a report or a gate shows for this judge and rubric."""
    if record is None:
        return CalibrationUse(
            rubric=rubric,
            judge=judge or "",
            state="uncalibrated",
            condition_id=condition_id,
        )
    return CalibrationUse(
        rubric=record.rubric,
        judge=record.judge,
        state=record.state,
        kappa=record.kappa,
        ci_low=record.ci_low,
        ci_high=record.ci_high,
        calibration_id=record.id,
        reason=record.reason,
        changed=record.changed,
        condition_id=condition_id,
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
    warning = calibration_warning(calibration_use(rubric, judge, record))
    if warning is not None:
        return warning
    if policy.use_ci_lower_bound:
        bound = "none" if record.ci_low is None else _number(record.ci_low)
        return f"kappa lower bound {bound} for {rubric} is below {_number(policy.min_kappa)}"
    point = "none" if record.kappa is None else _number(record.kappa)
    return f"kappa {point} for {rubric} is below {_number(policy.min_kappa)}"


def _number(value: float) -> str:
    if value == int(value):
        return str(int(value))
    return format(value, ".12g")
