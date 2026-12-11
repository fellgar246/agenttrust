"""The sentences a report and a gate share about one judge calibration."""

from __future__ import annotations

import math
from collections.abc import Sequence

from agenttrust_core.models.domain import CalibrationUse

__all__ = [
    "CALIBRATIONS_UNREAD",
    "NO_JUDGE_SCORED",
    "STALENESS_UNCHECKED",
    "calibration_limit",
    "calibration_warning",
    "changed_phrase",
]

CALIBRATIONS_UNREAD = "Judge calibrations could not be read; this report was still built."
STALENESS_UNCHECKED = (
    "Judge calibration staleness was not checked because the project configuration was not loaded."
)
NO_JUDGE_SCORED = "This run did not score an LLM judge."

_CHANGED = {
    "rubric": "the rubric changed",
    "model": "the configured model changed",
    "dataset": "the label dataset changed",
}


def changed_phrase(changed: Sequence[str]) -> str:
    """``the rubric changed``, or that phrase joined with the model and the dataset."""
    parts = [_CHANGED[name] for name in changed if name in _CHANGED]
    if not parts:
        return ""
    if len(parts) == 1:
        return parts[0]
    if len(parts) == 2:
        return f"{parts[0]} and {parts[1]}"
    return f"{parts[0]}, {parts[1]} and {parts[2]}"


def calibration_warning(item: CalibrationUse) -> str | None:
    """The sentence when this calibration should not be trusted.

    ``None`` when ``state`` is ``calibrated``. A wide interval is still ``None``:
    whether that interval blocks a gate is the gate's own policy.
    """
    if item.state == "calibrated":
        return None
    if item.calibration_id is None and item.reason is None and item.state == "uncalibrated":
        return f"no calibration for judge {item.judge} on {item.rubric}"
    if item.state == "stale":
        phrase = changed_phrase(item.changed)
        base = f"judge calibration for {item.rubric} is stale"
        return f"{base}: {phrase}" if phrase else base
    if item.reason:
        return f"judge calibration for {item.rubric} is uncalibrated ({item.reason})"
    return f"judge calibration for {item.rubric} is uncalibrated"


def calibration_limit(item: CalibrationUse) -> str:
    """The report-limit line: the warning, or the calibrated state, with kappa and the interval."""
    warning = calibration_warning(item)
    numbers = _numbers(item)
    if warning is None:
        base = f"{item.rubric} is calibrated"
        return f"{base}{numbers}"
    return f"{warning}{numbers}"


def _numbers(item: CalibrationUse) -> str:
    if item.kappa is None:
        return ""
    shown = f", kappa {_shown(item.kappa)}"
    if item.ci_low is None or item.ci_high is None:
        return shown
    return f"{shown} (95% CI {_shown(item.ci_low)} to {_shown(item.ci_high)})"


def _shown(value: float) -> str:
    """The same compact decimal the gate summary prints."""
    if math.isfinite(value) and value == math.trunc(value) and abs(value) < 1e15:
        return str(int(value))
    return format(value, ".12g")
