"""Cohen's kappa of a judge against human labels, with a bootstrap interval.

Kappa is 1 when the judge and the labels always agree, 0 when they agree only as
often as chance, and negative when they disagree more than chance. It is undefined
when the expected agreement is 1 (both always give the same verdict): that is not
scored as 1, and it is not a division by zero.

The interval resamples examples with :func:`case_bootstrap`. A resample that lands
on the undefined case is left at the point estimate, so it does not move the
interval. The seed is fixed.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

import numpy as np
import numpy.typing as npt

from agenttrust_core.stats.resampling import CaseData, case_bootstrap, case_data

__all__ = ["KAPPA_SEED", "CohenKappa", "cohen_kappa", "kappa_interval"]

KAPPA_SEED: Final = 0
"""Bootstrap seed of a calibration. The same labels and verdicts always give the same interval."""


def cohen_kappa(human: Sequence[bool], judged: Sequence[bool]) -> float | None:
    """Cohen's kappa of two binary verdicts, or ``None`` when it is undefined.

    Raises:
        ValueError: the two sequences differ in length, or there are no examples.
    """
    if len(human) != len(judged):
        raise ValueError("the human labels and the judge need the same number of examples")
    count = len(human)
    if count == 0:
        raise ValueError("kappa of no examples")
    human_pass = sum(human)
    judge_pass = sum(judged)
    both_pass = sum(left and right for left, right in zip(human, judged, strict=True))
    both_fail = sum(not left and not right for left, right in zip(human, judged, strict=True))
    expected = human_pass * judge_pass + (count - human_pass) * (count - judge_pass)
    if expected == count * count:
        return None
    observed = both_pass + both_fail
    return (observed * count - expected) / (count * count - expected)


def _from_matrix(values: npt.NDArray[np.float64]) -> float | None:
    human = [bool(item) for item in values[:, 0] >= 0.5]
    judged = [bool(item) for item in values[:, 1] >= 0.5]
    return cohen_kappa(human, judged)


@dataclass(frozen=True, slots=True)
class CohenKappa:
    """Kappa of one case per example. Column 0 is the human, column 1 the judge.

    ``point`` is the kappa of the whole sample. A resample whose expected agreement
    is 1 has no kappa and is reported as ``point``.
    """

    point: float

    def __call__(self, data: CaseData) -> float:
        value = _from_matrix(data.values)
        if value is None:
            raise ValueError("kappa is undefined")
        return value

    def resampled(self, data: CaseData, indices: npt.NDArray[np.int64]) -> npt.NDArray[np.float64]:
        rows = data.values[indices]
        samples = np.empty(indices.shape[0], dtype=np.float64)
        for index in range(indices.shape[0]):
            value = _from_matrix(rows[index])
            samples[index] = self.point if value is None else value
        return samples


def _clip(low: float, high: float) -> tuple[float, float]:
    """Keep an interval inside the range kappa can take."""
    return max(low, -1.0), min(high, 1.0)


def kappa_interval(
    human: Sequence[bool], judged: Sequence[bool]
) -> tuple[float, float, float] | None:
    """The point kappa and its 95% interval, or ``None`` when kappa is undefined.

    The interval is an expanded percentile bootstrap over examples, with
    :data:`KAPPA_SEED`.
    """
    point = cohen_kappa(human, judged)
    if point is None:
        return None
    rows = [[float(left), float(right)] for left, right in zip(human, judged, strict=True)]
    interval = case_bootstrap(case_data(rows), CohenKappa(point), seed=KAPPA_SEED)
    low, high = _clip(interval.low, interval.high)
    return interval.estimate, low, high
