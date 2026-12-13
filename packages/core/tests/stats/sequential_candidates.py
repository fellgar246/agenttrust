"""The candidates the simulation compared with the Robbins sequence the rerun uses.

A betting sequence on the round means is valid at every look, but it cannot use how
many cases went into each average. Wald's sequential probability ratio test controls
its error at ``threshold - indifference`` and ``threshold + indifference``, not when
the true mean sits on the threshold, and the gate has no indifference zone. Neither
ships: they stay here so the calibration test can check, on every run, that the
shipped sequence still keeps its error and stops sooner.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final, cast

import numpy as np
import numpy.typing as npt

from agenttrust_core.stats.resampling import DEFAULT_CONFIDENCE
from agenttrust_core.stats.sequential import (
    Outcome,
    SequentialDecision,
    _confidence,
    _mean_matrix,
    _op,
    _positive_int,
    _trial_matrix,
    _unit,
)

DEFAULT_INDIFFERENCE: Final = 0.025
"""Half of a five-point effect, so that effect lies outside Wald's zone."""
_FRACTIONS: Final = np.array([0.1, 0.25, 0.5, 0.75, 0.9], dtype=np.float64)
_SAFETY: Final = 0.9
_GRID_SIZE: Final = 201
_CHUNK: Final = 512
_ENDPOINT_ROOM: Final = 20.0


@dataclass(frozen=True, slots=True)
class SprtScale:
    """Log boundaries and the Bernoulli increment of Wald's test.

    ``success`` and ``failure`` are the log likelihood ratios of one trial, signed
    so that a positive ratio is evidence for the higher rate. ``low`` and ``high``
    are the log stopping boundaries. With the same error probability
    ``1 - confidence`` on each side, they are symmetric.
    """

    low: float
    high: float
    success: float
    failure: float
    lower_rate: float
    higher_rate: float


def betting_prefix_bounds(
    round_means: Sequence[float] | Sequence[Sequence[float]] | npt.NDArray[np.float64],
    *,
    confidence: float = DEFAULT_CONFIDENCE,
) -> tuple[npt.NDArray[np.float64], npt.NDArray[np.float64]]:
    """Betting confidence sequence after each prefix of ``round_means``.

    Each mean is one round, in [0, 1]. A one-dimensional array is one run; a
    two-dimensional array is a batch of runs, shaped ``(runs, rounds)``. The
    returned lower and upper arrays have that same shape. The grid of candidate
    means has 201 points, and each reported endpoint is pulled out by one grid
    step, so a mean that falls between two points is kept when either point is.

    Raises:
        ValueError: a mean is outside [0, 1], the array is empty or not 1d or 2d,
            or ``confidence`` is outside (0, 1).
    """
    matrix, vector = _mean_matrix(round_means)
    level = _confidence(confidence)
    lower = np.empty(matrix.shape, dtype=np.float64)
    upper = np.empty(matrix.shape, dtype=np.float64)
    for start in range(0, matrix.shape[0], _CHUNK):
        stop = min(start + _CHUNK, matrix.shape[0])
        chunk_lower, chunk_upper = _betting_chunk(matrix[start:stop], level)
        lower[start:stop] = chunk_lower
        upper[start:stop] = chunk_upper
    if vector:
        return lower[0], upper[0]
    return lower, upper


def sprt_scale(
    threshold: float,
    *,
    confidence: float = DEFAULT_CONFIDENCE,
    indifference: float = DEFAULT_INDIFFERENCE,
) -> SprtScale:
    """Boundaries of Wald's test on ``threshold ± indifference``.

    Raises:
        ValueError: ``confidence`` is outside (0, 1), or either hypothesis is
            outside (0, 1).
    """
    bar = _unit("threshold", threshold)
    level = _confidence(confidence)
    gap = _gap(bar, indifference)
    lower_rate = bar - gap
    higher_rate = bar + gap
    alpha = 1.0 - level
    return SprtScale(
        low=math.log(alpha / level),
        high=math.log(level / alpha),
        success=math.log(higher_rate / lower_rate),
        failure=math.log((1.0 - higher_rate) / (1.0 - lower_rate)),
        lower_rate=lower_rate,
        higher_rate=higher_rate,
    )


def sprt_cumulative_ratio(
    round_successes: Sequence[float]
    | Sequence[Sequence[float]]
    | npt.NDArray[np.float64]
    | npt.NDArray[np.int64],
    *,
    cases: int,
    threshold: float,
    indifference: float = DEFAULT_INDIFFERENCE,
) -> npt.NDArray[np.float64]:
    """Cumulative Bernoulli log likelihood ratio after each round.

    ``round_successes`` counts the successes in each round, out of ``cases`` trials.
    A positive value is evidence that the rate is ``threshold + indifference`` rather
    than ``threshold - indifference``. One dimension is one run; two dimensions are
    a batch shaped ``(runs, rounds)``.

    Raises:
        ValueError: a count is outside ``0..cases``, or the hypotheses leave (0, 1).
    """
    counts, vector = _count_matrix(round_successes)
    count = _positive_int("cases", cases)
    if np.any(counts < 0) or np.any(counts > count):
        raise ValueError("successes must be between 0 and cases")
    scale = sprt_scale(threshold, indifference=indifference)
    increment = counts * scale.success + (count - counts) * scale.failure
    ratio = cast(npt.NDArray[np.float64], np.cumsum(increment, axis=1))
    if vector:
        return cast(npt.NDArray[np.float64], ratio[0])
    return ratio


def sprt_decision(
    rows: Sequence[Sequence[object]],
    *,
    threshold: float,
    op: str,
    confidence: float = DEFAULT_CONFIDENCE,
    indifference: float = DEFAULT_INDIFFERENCE,
) -> SequentialDecision:
    """Wald's test at the current look, for an ordering condition.

    Trials are read round by round. The log likelihood ratio is compared with the
    boundaries once, on the whole prefix, which is the look a rerun actually takes.
    While the test continues, ``lower`` and ``upper`` are the two rates in the
    indifference zone. After it stops, the interval is the accepted side: above the
    higher rate, or below the lower rate. That interval describes the hypothesis
    that was accepted. It is not a confidence interval.

    Raises:
        ValueError: the rows, the threshold, ``op``, ``confidence`` or
            ``indifference`` is not usable.
    """
    matrix = _trial_matrix(rows)
    checked = _op(op)
    level = _confidence(confidence)
    scale = sprt_scale(threshold, confidence=level, indifference=indifference)
    successes = matrix.sum(axis=0, dtype=np.int64)
    ratio = sprt_cumulative_ratio(
        successes,
        cases=matrix.shape[0],
        threshold=threshold,
        indifference=indifference,
    )
    outcome = _sprt_outcome(float(ratio[-1]), scale, checked)
    if outcome == "continue":
        return SequentialDecision(outcome, scale.lower_rate, scale.higher_rate)
    if (checked in (">=", ">") and outcome == "pass") or (
        checked in ("<=", "<") and outcome == "fail"
    ):
        return SequentialDecision(outcome, scale.higher_rate, 1.0)
    return SequentialDecision(outcome, 0.0, scale.lower_rate)


def _betting_chunk(
    matrix: npt.NDArray[np.float64], confidence: float
) -> tuple[npt.NDArray[np.float64], npt.NDArray[np.float64]]:
    grid = np.linspace(0.0, 1.0, _GRID_SIZE)
    lambdas = _lambda_grid(grid)
    log_barrier = math.log(1.0 / (1.0 - confidence))
    runs, rounds = matrix.shape
    log_wealth = np.zeros((runs, lambdas.shape[0], lambdas.shape[1]))
    lower = np.empty((runs, rounds))
    upper = np.empty((runs, rounds))
    log_prior = -math.log(lambdas.shape[1])
    for index in range(rounds):
        deviation = matrix[:, index, None, None] - grid[None, :, None]
        log_wealth += np.log1p(lambdas[None, :, :] * deviation)
        log_capital = np.logaddexp.reduce(log_wealth, axis=-1) + log_prior
        lower[:, index], upper[:, index] = _intervals_from_survival(log_capital < log_barrier, grid)
    return lower, upper


def _lambda_grid(grid: npt.NDArray[np.float64]) -> npt.NDArray[np.float64]:
    """Fixed bets inside the open range where ``1 + λ(x - m)`` stays positive."""
    at_zero = grid <= 0.0
    at_one = grid >= 1.0
    interior = ~at_zero & ~at_one
    positive_room = np.empty_like(grid)
    negative_room = np.empty_like(grid)
    positive_room[interior] = _SAFETY / grid[interior]
    negative_room[interior] = _SAFETY / (1.0 - grid[interior])
    positive_room[at_zero] = _ENDPOINT_ROOM
    negative_room[at_zero] = _SAFETY
    positive_room[at_one] = _SAFETY
    negative_room[at_one] = _ENDPOINT_ROOM
    positive = _FRACTIONS[None, :] * positive_room[:, None]
    negative = -_FRACTIONS[None, :] * negative_room[:, None]
    return np.concatenate((negative, positive), axis=1)


def _intervals_from_survival(
    surviving: npt.NDArray[np.bool_], grid: npt.NDArray[np.float64]
) -> tuple[npt.NDArray[np.float64], npt.NDArray[np.float64]]:
    """Widen the surviving grid points by one step; an empty set stays [0, 1]."""
    step = float(grid[1] - grid[0])
    positions = np.arange(grid.size)
    first = np.where(surviving, positions, grid.size).min(axis=1)
    last = np.where(surviving, positions, -1).max(axis=1)
    alive = surviving.any(axis=1)
    lower = np.clip(grid[np.clip(first, 0, grid.size - 1)] - step, 0.0, 1.0)
    upper = np.clip(grid[np.clip(last, 0, grid.size - 1)] + step, 0.0, 1.0)
    return np.where(alive, lower, 0.0), np.where(alive, upper, 1.0)


def _sprt_outcome(ratio: float, scale: SprtScale, op: str) -> Outcome:
    favors_higher = ratio >= scale.high
    favors_lower = ratio <= scale.low
    if op in (">=", ">"):
        if favors_higher:
            return "pass"
        if favors_lower:
            return "fail"
        return "continue"
    if favors_lower:
        return "pass"
    if favors_higher:
        return "fail"
    return "continue"


def _count_matrix(
    round_successes: Sequence[float]
    | Sequence[Sequence[float]]
    | npt.NDArray[np.float64]
    | npt.NDArray[np.int64],
) -> tuple[npt.NDArray[np.int64], bool]:
    array = np.asarray(round_successes)
    if array.ndim not in (1, 2) or array.size == 0 or array.shape[-1] == 0:
        raise ValueError("round successes must be a non-empty 1d or 2d array")
    if not np.all(np.isfinite(array)):
        raise ValueError("round successes must be finite")
    counts = array.astype(np.int64)
    if not np.array_equal(counts, array):
        raise ValueError("round successes must be whole numbers")
    if array.ndim == 1:
        return counts[None, :], True
    return counts, False


def _gap(threshold: float, indifference: object) -> float:
    if isinstance(indifference, bool) or not isinstance(indifference, int | float):
        raise ValueError("indifference must be between 0 and 1")
    gap = float(indifference)
    if not math.isfinite(gap) or not 0.0 < gap < 1.0:
        raise ValueError("indifference must be between 0 and 1")
    if not 0.0 < threshold - gap < 1.0 or not 0.0 < threshold + gap < 1.0:
        raise ValueError("threshold ± indifference must lie inside (0, 1)")
    return gap
