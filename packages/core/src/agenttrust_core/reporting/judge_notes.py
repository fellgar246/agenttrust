"""Judge calibrations a report shows, read the same way a gate reads them."""

from __future__ import annotations

from collections.abc import Sequence

from agenttrust_core.config.project import LoadedProject
from agenttrust_core.errors import CorruptRecordError
from agenttrust_core.models.domain import CalibrationUse, JudgeCalibrationRecord, TrialRecord
from agenttrust_core.reporting.calibration_status import (
    CALIBRATIONS_UNREAD,
    STALENESS_UNCHECKED,
    calibration_warning,
)
from agenttrust_core.store.base import ResultStore

__all__ = ["judge_calibration_notes"]


def judge_calibration_notes(
    store: ResultStore,
    project: LoadedProject | None,
    records: Sequence[TrialRecord],
) -> tuple[tuple[CalibrationUse, ...], tuple[str, ...]]:
    """One calibration per judge this run scored, and the warnings that go with them.

    A judge that was not evaluated (no score, or ``passed`` is ``None``) is left out,
    so a missing cassette does not warn. When the store cannot be read, the report
    still builds and the warning says so. When ``project`` is ``None``, stored state
    is shown and staleness is not derived.
    """
    pairs = _judged(records)
    if not pairs:
        return (), ()
    stored = _read(store)
    if stored is None:
        return (), (CALIBRATIONS_UNREAD,)
    # Imported here so reporting can load without the gate package initializing it.
    from agenttrust_core.gates.calibration import (
        calibration_use,
        newest_calibration,
        observe_records,
    )

    notes: list[str] = []
    observed: Sequence[JudgeCalibrationRecord] = stored
    if project is None:
        notes.append(STALENESS_UNCHECKED)
    else:
        observed = observe_records(project, stored)
    uses: list[CalibrationUse] = []
    for judge, rubric in pairs:
        record = newest_calibration(observed, judge=judge, rubric=rubric)
        use = calibration_use(rubric, judge, record)
        warning = calibration_warning(use)
        if warning is not None:
            notes.append(warning)
        uses.append(use)
    return tuple(uses), tuple(notes)


def _judged(records: Sequence[TrialRecord]) -> tuple[tuple[str, str], ...]:
    pairs: list[tuple[str, str]] = []
    for record in records:
        for score in record.scores:
            usage = score.judge
            if usage is None or score.passed is None:
                continue
            pairs.append((usage.judge, usage.rubric))
    return tuple(dict.fromkeys(pairs))


def _read(store: ResultStore) -> tuple[JudgeCalibrationRecord, ...] | None:
    try:
        return tuple(store.list_judge_calibrations(limit=1000))
    except (OSError, CorruptRecordError):
        return None
