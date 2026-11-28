"""Bootstrap intervals and paired permutation p-values.

Cases are the resampling unit. A one-sample draw resamples the cases of a single run.
A paired draw takes the same cases for both runs, and a permutation exchanges the two
runs inside a case, trials and all. The seed fixes the draws, so the same runs always
produce the same numbers.

With at most 16 cases whose trials differ, the permutation p-value enumerates every
exchange. With one binary trial per case the enumeration is McNemar's exact test, for
any number of cases. Otherwise it is a Monte Carlo test with the ``(extremes + 1) /
(permutations + 1)`` correction, which cannot return 0.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final, Protocol

import numpy as np
import numpy.typing as npt

from agenttrust_core.stats.intervals import expanded_percentile
from agenttrust_core.stats.tests import mcnemar_exact

__all__ = [
    "DEFAULT_CONFIDENCE",
    "DEFAULT_PERMUTATIONS",
    "DEFAULT_RESAMPLES",
    "EXACT_PERMUTATION_LIMIT",
    "CaseData",
    "CaseMean",
    "CasePercentile",
    "Interval",
    "MeanDifference",
    "OneSampleStatistic",
    "PercentileDifference",
    "Statistic",
    "case_bootstrap",
    "case_data",
    "paired_bootstrap",
    "paired_permutation",
]

DEFAULT_CONFIDENCE: Final = 0.95
DEFAULT_RESAMPLES: Final = 2000
DEFAULT_PERMUTATIONS: Final = 10_000
EXACT_PERMUTATION_LIMIT: Final = 16
_BATCH: Final = 1024


@dataclass(frozen=True, slots=True)
class Interval:
    """A point estimate and the interval around it."""

    estimate: float
    low: float
    high: float


@dataclass(frozen=True, slots=True)
class CaseData:
    """Trial values of one run, one row per case.

    ``values`` has shape ``(cases, slots)``. Unused slots are NaN. ``sums`` and
    ``counts`` repeat the per-case sum and the number of finite values so a mean does
    not have to walk the matrix. Trials inside a case are a multiset: order does not
    matter.
    """

    values: npt.NDArray[np.float64]
    sums: npt.NDArray[np.float64]
    counts: npt.NDArray[np.float64]

    def __post_init__(self) -> None:
        cases = self.values.shape[0] if self.values.ndim == 2 else -1
        if cases < 1 or self.sums.shape != (cases,) or self.counts.shape != (cases,):
            raise ValueError("case data must have one row, one sum and one count per case")

    @property
    def n_cases(self) -> int:
        return int(self.values.shape[0])

    def select(self, indices: npt.NDArray[np.int64]) -> CaseData:
        """The cases at ``indices``, including repeats."""
        return CaseData(
            values=self.values[indices],
            sums=self.sums[indices],
            counts=self.counts[indices],
        )


class Statistic(Protocol):
    """A difference, candidate minus baseline, of two runs aligned by case."""

    def __call__(self, baseline: CaseData, candidate: CaseData) -> float: ...


def case_data(cases: Sequence[Sequence[float]]) -> CaseData:
    """Build per-case data from each case's trial values.

    Raises:
        ValueError: there are no cases, a case has no trials, or a value is not finite.
    """
    rows = [np.asarray(list(case), dtype=np.float64) for case in cases]
    if not rows:
        raise ValueError("no cases")
    if any(row.ndim != 1 for row in rows):
        raise ValueError("each case must be a sequence of trial values")
    if any(row.size == 0 for row in rows):
        raise ValueError("a case has no trials")
    if any(not np.all(np.isfinite(row)) for row in rows):
        raise ValueError("trial values must be finite")
    width = max(int(row.size) for row in rows)
    values = np.full((len(rows), width), np.nan, dtype=np.float64)
    for index, row in enumerate(rows):
        values[index, : row.size] = row
    return _from_values(values)


@dataclass(frozen=True, slots=True)
class MeanDifference:
    """Candidate mean minus baseline mean, weighted by the number of trials."""

    def __call__(self, baseline: CaseData, candidate: CaseData) -> float:
        return _mean(candidate) - _mean(baseline)

    def resampled(
        self,
        baseline: CaseData,
        candidate: CaseData,
        indices: npt.NDArray[np.int64],
    ) -> npt.NDArray[np.float64]:
        return _mean_of(candidate, indices) - _mean_of(baseline, indices)

    def swapped(
        self,
        baseline: CaseData,
        candidate: CaseData,
        swaps: npt.NDArray[np.bool_],
    ) -> npt.NDArray[np.float64]:
        baseline_sums, baseline_counts, candidate_sums, candidate_counts = _swapped_totals(
            baseline, candidate, swaps
        )
        return candidate_sums / candidate_counts - baseline_sums / baseline_counts


@dataclass(frozen=True, slots=True)
class PercentileDifference:
    """Candidate nearest-rank percentile minus the baseline's.

    The rank is the smallest one with ``fraction`` of the trials at or below it, the
    same rule the run uses for latency. ``fraction`` is in ``(0, 1]``.
    """

    fraction: float

    def __post_init__(self) -> None:
        if isinstance(self.fraction, bool) or not isinstance(self.fraction, int | float):
            raise ValueError("percentile must be between 0 and 1")
        fraction = float(self.fraction)
        if not math.isfinite(fraction) or not 0.0 < fraction <= 1.0:
            raise ValueError("percentile must be between 0 and 1")
        object.__setattr__(self, "fraction", fraction)

    def __call__(self, baseline: CaseData, candidate: CaseData) -> float:
        return _nearest_rank(candidate.values, self.fraction) - _nearest_rank(
            baseline.values, self.fraction
        )

    def resampled(
        self,
        baseline: CaseData,
        candidate: CaseData,
        indices: npt.NDArray[np.int64],
    ) -> npt.NDArray[np.float64]:
        return _percentile_rows(candidate.values[indices], self.fraction) - _percentile_rows(
            baseline.values[indices], self.fraction
        )

    def swapped(
        self,
        baseline: CaseData,
        candidate: CaseData,
        swaps: npt.NDArray[np.bool_],
    ) -> npt.NDArray[np.float64]:
        left, right = _aligned(baseline, candidate)
        taken = swaps[:, :, None]
        baseline_values = np.where(taken, right, left)
        candidate_values = np.where(taken, left, right)
        return _percentile_rows(candidate_values, self.fraction) - _percentile_rows(
            baseline_values, self.fraction
        )


class OneSampleStatistic(Protocol):
    """A reduction of one run. ``resampled`` evaluates every draw at once."""

    def __call__(self, data: CaseData) -> float:
        """The statistic on the observed cases."""

    def resampled(self, data: CaseData, indices: npt.NDArray[np.int64]) -> npt.NDArray[np.float64]:
        """The statistic on each draw. ``indices`` has shape ``(draws, cases)``."""


@dataclass(frozen=True, slots=True)
class CaseMean:
    """Trial-weighted mean of one run."""

    def __call__(self, data: CaseData) -> float:
        return _mean(data)

    def resampled(self, data: CaseData, indices: npt.NDArray[np.int64]) -> npt.NDArray[np.float64]:
        return _mean_of(data, indices)


@dataclass(frozen=True, slots=True)
class CasePercentile:
    """Nearest-rank percentile of one run, pooled across the resampled cases' trials."""

    fraction: float

    def __post_init__(self) -> None:
        if not 0.0 < self.fraction <= 1.0:
            raise ValueError("fraction must be in (0, 1]")

    def __call__(self, data: CaseData) -> float:
        return _nearest_rank(data.values, self.fraction)

    def resampled(self, data: CaseData, indices: npt.NDArray[np.int64]) -> npt.NDArray[np.float64]:
        return _percentile_rows(data.values[indices], self.fraction)


def case_bootstrap(
    data: CaseData,
    statistic: OneSampleStatistic,
    *,
    confidence: float = DEFAULT_CONFIDENCE,
    resamples: int = DEFAULT_RESAMPLES,
    seed: int,
) -> Interval:
    """Expanded-percentile interval for one run. Cases are drawn with replacement.

    Every trial of a drawn case stays with it. ``seed`` fixes the draws.
    """
    if data.n_cases < 1:
        raise ValueError("case bootstrap needs at least one case")
    draws = _as_count("resamples", resamples)
    rng = np.random.default_rng(_as_seed(seed))
    estimate = _finite(float(statistic(data)))
    indices = rng.integers(0, data.n_cases, size=(draws, data.n_cases), dtype=np.int64)
    samples = _resampled_one(statistic, data, indices)
    low, high = expanded_percentile(estimate, samples, confidence=confidence, cases=data.n_cases)
    return Interval(estimate=estimate, low=low, high=high)


def paired_bootstrap(
    baseline: CaseData,
    candidate: CaseData,
    statistic: Statistic,
    *,
    confidence: float = DEFAULT_CONFIDENCE,
    resamples: int = DEFAULT_RESAMPLES,
    seed: int,
) -> Interval:
    """Expanded percentile interval of ``statistic`` under paired case resampling.

    Each resample draws cases with replacement and keeps all of their trials. The same
    draw is applied to both runs.

    Raises:
        ValueError: the runs are not aligned, or a count or the seed is invalid.
    """
    _require_aligned(baseline, candidate)
    draws = _as_count("resamples", resamples)
    rng = np.random.default_rng(_as_seed(seed))
    estimate = _finite(float(statistic(baseline, candidate)))
    indices = rng.integers(0, baseline.n_cases, size=(draws, baseline.n_cases), dtype=np.int64)
    samples = _resampled(statistic, baseline, candidate, indices)
    low, high = expanded_percentile(
        estimate, samples, confidence=confidence, cases=baseline.n_cases
    )
    return Interval(estimate=estimate, low=low, high=high)


def paired_permutation(
    baseline: CaseData,
    candidate: CaseData,
    statistic: Statistic,
    *,
    permutations: int = DEFAULT_PERMUTATIONS,
    seed: int,
) -> float:
    """Two-sided p-value from exchanging the two runs inside each case.

    Cases whose trial values already match are not exchanged: they cannot move the
    statistic. At most :data:`EXACT_PERMUTATION_LIMIT` differing cases are enumerated.
    One binary trial per case with :class:`MeanDifference` uses :func:`mcnemar_exact`.
    Every other comparison is Monte Carlo.

    Raises:
        ValueError: the runs are not aligned, or a count or the seed is invalid.
    """
    _require_aligned(baseline, candidate)
    draws = _as_count("permutations", permutations)
    _as_seed(seed)
    observed = _finite(float(statistic(baseline, candidate)))
    if isinstance(statistic, MeanDifference) and _binary_one_trial(baseline, candidate):
        return mcnemar_exact(*_discordant(baseline, candidate))
    differing = np.flatnonzero(_cases_differ(baseline, candidate))
    if differing.size == 0:
        return 1.0
    if differing.size <= EXACT_PERMUTATION_LIMIT:
        return _enumerated_p(baseline, candidate, statistic, observed, differing)
    return _monte_carlo_p(
        baseline,
        candidate,
        statistic,
        observed,
        differing,
        permutations=draws,
        seed=seed,
    )


def _mean(data: CaseData) -> float:
    total = float(data.counts.sum())
    if total == 0.0:
        raise ValueError("mean of no trials")
    return float(data.sums.sum() / total)


def _mean_of(data: CaseData, indices: npt.NDArray[np.int64]) -> npt.NDArray[np.float64]:
    counts = data.counts[indices].sum(axis=1)
    if np.any(counts == 0.0):
        raise ValueError("mean of no trials")
    return data.sums[indices].sum(axis=1) / counts


def _swapped_totals(
    baseline: CaseData,
    candidate: CaseData,
    swaps: npt.NDArray[np.bool_],
) -> tuple[npt.NDArray[np.float64], ...]:
    baseline_sums = np.where(swaps, candidate.sums, baseline.sums).sum(axis=1)
    baseline_counts = np.where(swaps, candidate.counts, baseline.counts).sum(axis=1)
    candidate_sums = np.where(swaps, baseline.sums, candidate.sums).sum(axis=1)
    candidate_counts = np.where(swaps, baseline.counts, candidate.counts).sum(axis=1)
    if np.any(baseline_counts == 0.0) or np.any(candidate_counts == 0.0):
        raise ValueError("mean of no trials")
    return baseline_sums, baseline_counts, candidate_sums, candidate_counts


def _nearest_rank(values: npt.NDArray[np.float64], fraction: float) -> float:
    finite = values[np.isfinite(values)]
    if finite.size == 0:
        raise ValueError("percentile of no values")
    ordered = np.sort(finite)
    rank = max(1, math.ceil(fraction * int(finite.size)))
    return float(ordered[rank - 1])


def _percentile_rows(values: npt.NDArray[np.float64], fraction: float) -> npt.NDArray[np.float64]:
    """Nearest-rank percentile of each leading row, ignoring NaN padding."""
    flat = values.reshape(values.shape[0], -1)
    ordered = np.sort(flat, axis=1)
    counts = np.sum(np.isfinite(ordered), axis=1)
    if np.any(counts == 0):
        raise ValueError("percentile of no values")
    ranks = np.fromiter(
        (max(1, math.ceil(fraction * int(count))) - 1 for count in counts),
        dtype=np.int64,
        count=int(counts.size),
    )
    return ordered[np.arange(ordered.shape[0]), ranks]


def _resampled_one(
    statistic: OneSampleStatistic,
    data: CaseData,
    indices: npt.NDArray[np.int64],
) -> npt.NDArray[np.float64]:
    resampled = getattr(statistic, "resampled", None)
    if not callable(resampled):
        return np.array(
            [_finite(float(statistic(data.select(row)))) for row in indices],
            dtype=np.float64,
        )
    samples = np.asarray(resampled(data, indices), dtype=np.float64)
    if samples.shape != (indices.shape[0],) or not np.all(np.isfinite(samples)):
        raise ValueError("statistic must be finite")
    return samples


def _resampled(
    statistic: Statistic,
    baseline: CaseData,
    candidate: CaseData,
    indices: npt.NDArray[np.int64],
) -> npt.NDArray[np.float64]:
    resampled = getattr(statistic, "resampled", None)
    if not callable(resampled):
        return np.array(
            [
                _finite(float(statistic(baseline.select(row), candidate.select(row))))
                for row in indices
            ],
            dtype=np.float64,
        )
    samples = np.asarray(resampled(baseline, candidate, indices), dtype=np.float64)
    if samples.shape != (indices.shape[0],) or not np.all(np.isfinite(samples)):
        raise ValueError("statistic must be finite")
    return samples


def _swapped(
    statistic: Statistic,
    baseline: CaseData,
    candidate: CaseData,
    swaps: npt.NDArray[np.bool_],
) -> npt.NDArray[np.float64]:
    swapped = getattr(statistic, "swapped", None)
    parts: list[npt.NDArray[np.float64]] = []
    for start in range(0, swaps.shape[0], _BATCH):
        batch = swaps[start : start + _BATCH]
        if callable(swapped):
            values = np.asarray(swapped(baseline, candidate, batch), dtype=np.float64)
        else:
            values = _swapped_generic(statistic, baseline, candidate, batch)
        if values.shape != (batch.shape[0],) or not np.all(np.isfinite(values)):
            raise ValueError("statistic must be finite")
        parts.append(values)
    return np.concatenate(parts)


def _swapped_generic(
    statistic: Statistic,
    baseline: CaseData,
    candidate: CaseData,
    swaps: npt.NDArray[np.bool_],
) -> npt.NDArray[np.float64]:
    left, right = _aligned(baseline, candidate)
    out = np.empty(swaps.shape[0], dtype=np.float64)
    for index, swap in enumerate(swaps):
        taken = swap[:, None]
        out[index] = _finite(
            float(
                statistic(
                    _from_values(np.where(taken, right, left)),
                    _from_values(np.where(taken, left, right)),
                )
            )
        )
    return out


def _enumerated_p(
    baseline: CaseData,
    candidate: CaseData,
    statistic: Statistic,
    observed: float,
    differing: npt.NDArray[np.intp],
) -> float:
    total = 1 << int(differing.size)
    extreme = 0
    for start in range(0, total, _BATCH):
        size = min(_BATCH, total - start)
        swaps = _exact_swaps(start, size, differing, baseline.n_cases)
        extreme += _extreme_count(_swapped(statistic, baseline, candidate, swaps), observed)
    return extreme / total


def _monte_carlo_p(
    baseline: CaseData,
    candidate: CaseData,
    statistic: Statistic,
    observed: float,
    differing: npt.NDArray[np.intp],
    *,
    permutations: int,
    seed: int,
) -> float:
    rng = np.random.default_rng(seed)
    swaps = np.zeros((permutations, baseline.n_cases), dtype=bool)
    swaps[:, differing] = (
        rng.integers(0, 2, size=(permutations, differing.size), dtype=np.int8) == 1
    )
    extreme = _extreme_count(_swapped(statistic, baseline, candidate, swaps), observed)
    return (extreme + 1) / (permutations + 1)


def _exact_swaps(
    start: int,
    size: int,
    differing: npt.NDArray[np.intp],
    n_cases: int,
) -> npt.NDArray[np.bool_]:
    patterns = np.arange(start, start + size, dtype=np.int64)
    swaps = np.zeros((size, n_cases), dtype=bool)
    for bit, position in enumerate(differing):
        swaps[:, position] = (patterns & (np.int64(1) << int(bit))) != 0
    return swaps


def _extreme_count(samples: npt.NDArray[np.float64], observed: float) -> int:
    """How many ``samples`` are at least as far from 0 as ``observed``.

    A few ulps of slack keep the observed exchange, which is always one of the
    enumerated patterns, from falling out of the tail because of addition order.
    """
    threshold = abs(observed)
    tolerance = 1e-9 * max(1.0, threshold) + 1e-12
    return int(np.count_nonzero(np.abs(samples) + tolerance >= threshold))


def _cases_differ(baseline: CaseData, candidate: CaseData) -> npt.NDArray[np.bool_]:
    left, right = _aligned(baseline, candidate)
    left = np.sort(left, axis=1)
    right = np.sort(right, axis=1)
    missing = np.isnan(left) & np.isnan(right)
    return np.any((left != right) & ~missing, axis=1)


def _binary_one_trial(baseline: CaseData, candidate: CaseData) -> bool:
    if not (np.all(baseline.counts == 1.0) and np.all(candidate.counts == 1.0)):
        return False
    finite = np.concatenate(
        [
            baseline.values[np.isfinite(baseline.values)],
            candidate.values[np.isfinite(candidate.values)],
        ]
    )
    return bool(finite.size) and bool(np.all((finite == 0.0) | (finite == 1.0)))


def _discordant(baseline: CaseData, candidate: CaseData) -> tuple[int, int]:
    baseline_value = np.nansum(baseline.values, axis=1)
    candidate_value = np.nansum(candidate.values, axis=1)
    baseline_only = int(np.sum((baseline_value == 1.0) & (candidate_value == 0.0)))
    candidate_only = int(np.sum((baseline_value == 0.0) & (candidate_value == 1.0)))
    return baseline_only, candidate_only


def _aligned(
    baseline: CaseData, candidate: CaseData
) -> tuple[npt.NDArray[np.float64], npt.NDArray[np.float64]]:
    width = max(baseline.values.shape[1], candidate.values.shape[1])
    return _pad(baseline.values, width), _pad(candidate.values, width)


def _pad(values: npt.NDArray[np.float64], width: int) -> npt.NDArray[np.float64]:
    if values.shape[1] == width:
        return values
    padded = np.full((values.shape[0], width), np.nan, dtype=np.float64)
    padded[:, : values.shape[1]] = values
    return padded


def _from_values(values: npt.NDArray[np.float64]) -> CaseData:
    counts = np.sum(np.isfinite(values), axis=1)
    sums = np.nansum(values, axis=1)
    return CaseData(values=values, sums=sums, counts=counts)


def _require_aligned(baseline: CaseData, candidate: CaseData) -> None:
    if baseline.n_cases != candidate.n_cases:
        raise ValueError("baseline and candidate must have the same number of cases")


def _finite(value: float) -> float:
    if not math.isfinite(value):
        raise ValueError("statistic must be finite")
    return value


def _as_count(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int | np.integer):
        raise ValueError(f"{name} must be an int of at least 1")
    number = int(value)
    if number < 1:
        raise ValueError(f"{name} must be an int of at least 1")
    return number


def _as_seed(seed: object) -> int:
    if isinstance(seed, bool) or not isinstance(seed, int | np.integer):
        raise ValueError("seed must be a non-negative int")
    number = int(seed)
    if number < 0:
        raise ValueError("seed must be a non-negative int")
    return number
