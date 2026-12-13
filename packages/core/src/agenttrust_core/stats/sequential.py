"""Anytime-valid decisions for the mean success rate of a fixed set of cases.

A rerun adds trials to cases the suite already has. It does not draw new cases, so
the quantity here is the average of those cases' own success probabilities, not the
rate of a new case drawn from a larger population. A round is one new trial on every
case, and the round's mean is one observation in [0, 1]. Further rounds shrink this
interval. An interval that treated the cases as a sample from a larger population
would not: the spread between cases remains however many trials each case gets.

:func:`sequential_decision` is what a rerun calls after the original run and after
every extra round. It returns ``pass``, ``fail`` or ``continue``. ``pass`` means the
interval lies on the acceptable side of the threshold, and ``fail`` means it lies on
the other side. The interval is a Robbins normal mixture. Each round mean is an
average of one trial from every case, so Hoeffding's proxy for that average is
``1 / (4 * cases)``. Mixing a normal prior on the boundary makes the interval valid
at every look: the chance it ever excludes the true mean is at most ``1 - confidence``.

A fixed-seed simulation compared this interval with a betting sequence on the round
means, which is valid but cannot use how many cases went into each average, and with
Wald's sequential probability ratio test, which controls its error only at the edges
of an indifference zone the gate does not have. The simulation lives with the tests,
and it checks on every run that this interval still keeps its error and stops sooner.

Pass-at-k and pass^k are fractions of cases, and another trial changes what they
count, so they are not estimated here. A comparison against a baseline is not either.
The interval of a run that does not rerun is a different estimate and stays as it is.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final, Literal

import numpy as np
import numpy.typing as npt

from agenttrust_core.stats.resampling import DEFAULT_CONFIDENCE

__all__ = [
    "PROCEDURE",
    "SequentialDecision",
    "extra_rounds",
    "interval_outcome",
    "robbins_prefix_bounds",
    "sequential_decision",
]

Outcome = Literal["pass", "fail", "continue"]
"""``continue`` means the interval still covers the threshold; the rerun looks again."""

PROCEDURE: Final = "robbins"
"""The procedure :func:`sequential_decision` applies. A fixed-seed simulation selected it."""

_ORDERING_OPS: Final = frozenset({">=", ">", "<=", "<"})


@dataclass(frozen=True, slots=True)
class SequentialDecision:
    """The call at one look: an outcome and the interval that produced it."""

    outcome: Outcome
    lower: float
    upper: float


def extra_rounds(cases: int, max_extra_trials: int) -> int:
    """Complete rounds of one new trial per case that ``max_extra_trials`` can buy.

    A partial round would leave the cases with different numbers of trials, and a
    look is defined only when every case has been tried the same number of times.
    Leftover trials are not used. The original run is the first look; these rounds
    are the ones after it.

    Raises:
        ValueError: ``cases`` is not a positive int, or ``max_extra_trials`` is negative.
    """
    count = _positive_int("cases", cases)
    budget = _nonnegative_int("max_extra_trials", max_extra_trials)
    return budget // count


def interval_outcome(lower: float, upper: float, threshold: float, op: str) -> Outcome:
    """How an interval decides an ordering condition.

    ``>=`` passes when ``lower`` is at least the threshold and fails when ``upper``
    is below it. ``>`` passes when ``lower`` is above the threshold and fails when
    ``upper`` is at most it. ``<=`` and ``<`` mirror those two rules. Anything else
    continues.

    Raises:
        ValueError: a bound or the threshold is not finite, or ``op`` is not an
            ordering operator.
    """
    low = _finite("lower", lower)
    high = _finite("upper", upper)
    if high < low:
        raise ValueError("upper must be at least lower")
    bar = _unit("threshold", threshold)
    checked = _op(op)
    if checked == ">=":
        passes, fails = low >= bar, high < bar
    elif checked == ">":
        passes, fails = low > bar, high <= bar
    elif checked == "<=":
        passes, fails = high <= bar, low > bar
    else:
        passes, fails = high < bar, low >= bar
    if passes:
        return "pass"
    if fails:
        return "fail"
    return "continue"


def sequential_decision(
    rows: Sequence[Sequence[object]],
    *,
    threshold: float,
    op: str,
    confidence: float = DEFAULT_CONFIDENCE,
) -> SequentialDecision:
    """Decide one look from the trials stored so far.

    ``rows`` has one row per case and one 0/1 trial per round. Every case must have
    the same number of trials: pass the original run first, then the rows again
    after each extra round from :func:`extra_rounds`. The interval is the Robbins
    mixture at ``confidence``. There is no seed; the same rows always decide the
    same way.

    Raises:
        ValueError: the rows, the threshold, ``op`` or ``confidence`` is not usable.
    """
    matrix = _trial_matrix(rows)
    bar = _unit("threshold", threshold)
    checked = _op(op)
    level = _confidence(confidence)
    lower, upper = robbins_prefix_bounds(
        matrix.mean(axis=0), cases=matrix.shape[0], confidence=level
    )
    low = float(lower[-1])
    high = float(upper[-1])
    return SequentialDecision(interval_outcome(low, high, bar, checked), low, high)


def robbins_prefix_bounds(
    round_means: Sequence[float] | Sequence[Sequence[float]] | npt.NDArray[np.float64],
    *,
    cases: int,
    confidence: float = DEFAULT_CONFIDENCE,
) -> tuple[npt.NDArray[np.float64], npt.NDArray[np.float64]]:
    """Robbins normal-mixture sequence after each prefix, clipped to [0, 1].

    Each round mean must be the average of ``cases`` independent trials in [0, 1].
    The variance proxy of one round is then ``1 / (4 * cases)``, and the mixing
    scale ``rho`` is that same proxy, chosen before seeing the data. The boundary
    at every prefix is ``sqrt((V + rho) * log((V + rho) / (rho * alpha^2)))`` on
    the cumulative sum, with ``alpha = 1 - confidence``.

    Raises:
        ValueError: ``cases`` is not a positive int, a mean is outside [0, 1], or
            ``confidence`` is outside (0, 1).
    """
    matrix, vector = _mean_matrix(round_means)
    count = _positive_int("cases", cases)
    alpha = 1.0 - _confidence(confidence)
    proxy = 1.0 / (4.0 * count)
    rounds = np.arange(1, matrix.shape[1] + 1, dtype=np.float64)
    variance = rounds * proxy + proxy
    width = np.sqrt(variance * np.log(variance / (proxy * alpha * alpha))) / rounds
    estimate = np.cumsum(matrix, axis=1) / rounds
    lower = np.clip(estimate - width, 0.0, 1.0)
    upper = np.clip(estimate + width, 0.0, 1.0)
    if vector:
        return lower[0], upper[0]
    return lower, upper


def _trial_matrix(rows: Sequence[Sequence[object]]) -> npt.NDArray[np.float64]:
    if len(rows) == 0:
        raise ValueError("at least one case is required")
    width = len(rows[0])
    if width == 0:
        raise ValueError("at least one trial per case is required")
    values: list[list[float]] = []
    for row in rows:
        if len(row) != width:
            raise ValueError("every case must have the same number of trials")
        values.append([_binary(trial) for trial in row])
    return np.asarray(values, dtype=np.float64)


def _mean_matrix(
    round_means: Sequence[float] | Sequence[Sequence[float]] | npt.NDArray[np.float64],
) -> tuple[npt.NDArray[np.float64], bool]:
    array = np.asarray(round_means, dtype=np.float64)
    if array.ndim not in (1, 2) or array.size == 0 or array.shape[-1] == 0:
        raise ValueError("round means must be a non-empty 1d or 2d array")
    if not np.all(np.isfinite(array)) or np.any(array < 0.0) or np.any(array > 1.0):
        raise ValueError("round means must be between 0 and 1")
    if array.ndim == 1:
        return array[None, :], True
    return array, False


def _binary(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float | np.integer | np.floating):
        raise ValueError("trials must be 0 or 1")
    number = float(value)
    if number not in (0.0, 1.0):
        raise ValueError("trials must be 0 or 1")
    return number


def _op(op: object) -> str:
    if not isinstance(op, str) or op not in _ORDERING_OPS:
        raise ValueError("op must be one of >=, >, <=, <")
    return op


def _confidence(confidence: object) -> float:
    if isinstance(confidence, bool) or not isinstance(confidence, int | float):
        raise ValueError("confidence must be between 0 and 1")
    level = float(confidence)
    if not math.isfinite(level) or not 0.0 < level < 1.0:
        raise ValueError("confidence must be between 0 and 1")
    return level


def _unit(name: str, value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ValueError(f"{name} must be between 0 and 1")
    number = float(value)
    if not math.isfinite(number) or not 0.0 <= number <= 1.0:
        raise ValueError(f"{name} must be between 0 and 1")
    return number


def _finite(name: str, value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ValueError(f"{name} must be finite")
    number = float(value)
    if not math.isfinite(number):
        raise ValueError(f"{name} must be finite")
    return number


def _positive_int(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{name} must be a positive int")
    return value


def _nonnegative_int(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative int")
    return value
