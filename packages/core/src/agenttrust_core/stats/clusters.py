"""Intraclass correlation, effective sample size, and a sample-size hint.

Trials that share a case move together. The effective sample size discounts the extra
trials: ``n_eff = n_trials / (1 + (mean_trials - 1) * ICC)``, where ``mean_trials`` is
the mean number of trials per case and the ICC is the one-way random-effects
correlation, truncated at 0.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass

import numpy as np

from agenttrust_core.stats.intervals import normal_quantile

__all__ = ["effective_sample_size", "intraclass_correlation", "suggested_cases"]


@dataclass(frozen=True, slots=True)
class _Anova:
    n_cases: int
    n_trials: int
    icc: float


def intraclass_correlation(values_per_case: Sequence[Sequence[float]]) -> float:
    """One-way ANOVA intraclass correlation, truncated to ``[0, 1]``.

    With fewer than two cases, or with no within-case variation to compare, the
    correlation is 0. When cases differ and nothing varies inside them, it is 1.
    """
    return _anova(values_per_case).icc


def effective_sample_size(values_per_case: Sequence[Sequence[float]]) -> float:
    """Effective number of trials after accounting for clustering.

    ICC 0 leaves every trial; ICC 1 leaves one trial per case. The result lies
    between the number of cases and the number of trials.
    """
    summary = _anova(values_per_case)
    if summary.icc <= 0.0:
        return float(summary.n_trials)
    if summary.icc >= 1.0:
        return float(summary.n_cases)
    mean_trials = summary.n_trials / summary.n_cases
    return summary.n_trials / (1.0 + (mean_trials - 1.0) * summary.icc)


def suggested_cases(
    differences: Sequence[float],
    delta: float,
    *,
    alpha: float,
    power: float = 0.8,
) -> int | None:
    """Paired cases needed to detect ``delta`` at ``power``, given the case differences.

    The estimate is ``((z_(1 - alpha/2) + z_power) * sd(d_i) / abs(delta))**2``, rounded
    up. ``sd`` is the sample standard deviation of the per-case differences. Returns
    ``None`` when that deviation is 0, ``delta`` is 0, or there are fewer than two
    differences: there is nothing to scale.

    Raises:
        ValueError: a difference is not finite, or ``alpha`` or ``power`` is outside
            (0, 1).
    """
    if isinstance(delta, bool) or not isinstance(delta, int | float):
        raise ValueError("delta must be finite")
    effect = float(delta)
    if not math.isfinite(effect):
        raise ValueError("delta must be finite")
    alpha = _open_unit("alpha", alpha)
    power = _open_unit("power", power)
    values = _finite_values(differences)
    if values.size < 2 or effect == 0.0:
        return None
    deviation = float(values.std(ddof=1))
    if deviation == 0.0:
        return None
    z_alpha = normal_quantile(1.0 - alpha / 2.0)
    z_power = normal_quantile(power)
    needed = ((z_alpha + z_power) * deviation / abs(effect)) ** 2
    if not math.isfinite(needed):
        return None
    return math.ceil(needed)


def _anova(values_per_case: Sequence[Sequence[float]]) -> _Anova:
    groups = _groups(values_per_case)
    n_cases = len(groups)
    counts = np.array([group.size for group in groups], dtype=np.float64)
    n_trials = int(counts.sum())
    if n_cases < 2 or n_trials == n_cases:
        return _Anova(n_cases, n_trials, 0.0)
    means = np.array([float(group.mean()) for group in groups], dtype=np.float64)
    grand = float(np.concatenate(groups).mean())
    between = float(np.sum(counts * (means - grand) ** 2))
    within = float(
        sum(np.sum((group - mean) ** 2) for group, mean in zip(groups, means, strict=True))
    )
    df_between = n_cases - 1
    df_within = n_trials - n_cases
    mean_between = between / df_between
    mean_within = within / df_within
    # Unbalanced groups use the usual ANOVA group size, not the plain average.
    group_size = (n_trials - float(np.sum(counts**2)) / n_trials) / df_between
    if mean_within == 0.0 and mean_between == 0.0:
        icc = 0.0
    elif mean_within == 0.0:
        icc = 1.0
    else:
        raw = (mean_between - mean_within) / (mean_between + (group_size - 1.0) * mean_within)
        icc = min(1.0, max(0.0, raw))
    return _Anova(n_cases, n_trials, icc)


def _groups(values_per_case: Sequence[Sequence[float]]) -> tuple[np.ndarray, ...]:
    if not values_per_case:
        raise ValueError("no cases")
    groups: list[np.ndarray] = []
    for case in values_per_case:
        values = np.asarray(list(case), dtype=np.float64)
        if values.ndim != 1 or values.size == 0:
            raise ValueError("a case has no trials")
        if not np.all(np.isfinite(values)):
            raise ValueError("trial values must be finite")
        groups.append(values)
    return tuple(groups)


def _finite_values(differences: Sequence[float]) -> np.ndarray:
    values = np.asarray(list(differences), dtype=np.float64)
    if values.ndim != 1:
        raise ValueError("differences must be a sequence of numbers")
    if values.size and not np.all(np.isfinite(values)):
        raise ValueError("differences must be finite")
    return values


def _open_unit(name: str, value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ValueError(f"{name} must be between 0 and 1")
    number = float(value)
    if not math.isfinite(number) or not 0.0 < number < 1.0:
        raise ValueError(f"{name} must be between 0 and 1")
    return number
