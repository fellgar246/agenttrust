"""Run a judge over a label dataset and record how well it agrees.

An example the judge does not answer is reported and left out of the kappa. The
stored state is ``calibrated`` when at least 100 examples were scored and kappa is
at least 0.6. Otherwise it is ``uncalibrated``, with a reason. ``stale`` is not
written here; a reader derives it when the rubric, the configured model or the
dataset has changed.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Final, Literal

from agenttrust_core.config.hashing import HashKind, config_hash
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.harness.ports import TrialRef
from agenttrust_core.judges.agreement import kappa_interval
from agenttrust_core.judges.dataset import calibration_suite, dataset_hash, redacted_trial
from agenttrust_core.judges.service import Judges
from agenttrust_core.models.config.calibration import CalibrationLabelsFile
from agenttrust_core.models.domain import JudgeCalibrationRecord
from agenttrust_core.models.ids import new_id
from agenttrust_core.redaction import Redactor

__all__ = ["MIN_EXAMPLES", "MIN_KAPPA", "CalibrationRun", "run_calibration"]

MIN_EXAMPLES: Final = 100
"""A judge needs at least this many scored examples to be calibrated."""

MIN_KAPPA: Final = 0.6
"""The point kappa a calibrated judge must reach. The interval is reported beside it."""


@dataclass(frozen=True, slots=True)
class CalibrationRun:
    """What one calibration produced."""

    record: JudgeCalibrationRecord
    accuracy: float | None
    """Share of scored examples the judge and the label agree on.

    ``None`` when none were scored.
    """
    unanswered: tuple[tuple[str, str], ...]
    """``(example id, reason)`` for examples the judge did not answer."""
    unlabeled: tuple[str, ...] = ()
    """Example ids with no human verdict. They are not sent to the judge."""


def _state(
    count: int, kappa: float | None
) -> tuple[
    Literal["calibrated", "uncalibrated"],
    Literal["insufficient_labels", "low_agreement", "undefined_kappa"] | None,
]:
    if count < MIN_EXAMPLES:
        return "uncalibrated", "insufficient_labels"
    if kappa is None:
        return "uncalibrated", "undefined_kappa"
    if kappa < MIN_KAPPA:
        return "uncalibrated", "low_agreement"
    return "calibrated", None


def run_calibration(
    judges: Judges,
    project: LoadedProject,
    rubric_path: str,
    labels: CalibrationLabelsFile,
    *,
    judge: str,
    redactor: Redactor | None = None,
) -> CalibrationRun:
    """Score every labeled example and build the calibration record. It does not store it.

    An example whose ``passed`` is null is skipped: the judge is not called, and the
    example is not part of the count, the accuracy or kappa.

    ``judge`` is the judge's name in the project. The record's ``judge_model`` is the
    model name configured for that judge, which is also what a later read compares
    when it decides the calibration is stale. The model a provider reports after the
    call can be more specific and is not used here.
    """
    model = project.manifest.judges[judge]
    rubric = project.rubrics[rubric_path].model
    secrets = redactor if redactor is not None else Redactor()
    human: list[bool] = []
    judged: list[bool] = []
    unanswered: list[tuple[str, str]] = []
    unlabeled: list[str] = []
    for example in labels.examples:
        if example.passed is None:
            unlabeled.append(example.id)
            continue
        verdict = judges.score_shown(
            judge,
            rubric_path,
            redacted_trial(example.trial, secrets).model_dump(mode="json", exclude_none=True),
            threshold=labels.threshold,
            ref=TrialRef(
                run_id="calibration",
                trial_id=example.id,
                suite=calibration_suite(rubric_path),
                case_id=example.id,
                attempt=1,
            ),
        )
        if verdict.passed is None:
            unanswered.append((example.id, verdict.reason or "the judge gave no answer"))
            continue
        human.append(example.passed)
        judged.append(verdict.passed)
    interval = kappa_interval(human, judged) if human else None
    kappa = None if interval is None else interval[0]
    state, reason = _state(len(human), kappa)
    agreed = sum(left is right for left, right in zip(human, judged, strict=True))
    return CalibrationRun(
        record=JudgeCalibrationRecord(
            id=new_id("cal"),
            rubric=rubric_path,
            judge=judge,
            state=state,
            kappa=kappa,
            ci_low=None if interval is None else interval[1],
            ci_high=None if interval is None else interval[2],
            created_at=datetime.now(UTC),
            rubric_hash=config_hash(HashKind.RUBRIC, rubric),
            judge_model=model.name,
            dataset_hash=dataset_hash(labels),
            examples=len(human),
            reason=reason,
        ),
        accuracy=None if not human else agreed / len(human),
        unanswered=tuple(unanswered),
        unlabeled=tuple(unlabeled),
    )
