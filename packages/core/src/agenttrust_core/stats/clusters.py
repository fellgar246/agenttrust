"""Intraclass correlation, effective sample size, and a sample-size hint.

Trials that share a case move together. The effective sample size discounts the extra
trials: ``n_eff = n_trials / (1 + (mean_trials - 1) * ICC)``, where ``mean_trials`` is
the mean number of trials per case and the ICC is the one-way random-effects
correlation, truncated at 0.
"""

from __future__ import annotations

import math
import statistics
from collections.abc import Sequence
from dataclasses import dataclass

import numpy as np

from agenttrust_core.models.enums import MinEffectRepeatsStatus
from agenttrust_core.stats.intervals import normal_quantile

__all__ = [
    "effective_sample_size",
    "intraclass_correlation",
    "plan_repeats",
    "repeats_for_effect",
    "suggested_cases",
    "suggested_repeats",
]


@dataclass(frozen=True, slots=True)
class _Anova:
    n_cases: int
    n_trials: int
    icc: float


@dataclass(frozen=True, slots=True)
class _PairedVariance:
    cases: int
    sigma_between: float
    sigma_within: float
    current_repeats: int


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
    # Products, not ``**``: a float power raises OverflowError instead of giving inf.
    scaled = (z_alpha + z_power) * deviation / abs(effect)
    needed = scaled * scaled
    if not math.isfinite(needed):
        return None
    return math.ceil(needed)


def repeats_for_effect(
    delta: float,
    *,
    cases: int,
    sigma_between: float,
    sigma_within: float,
    alpha: float,
    power: float = 0.8,
) -> int | None:
    """Repeats per side that let ``cases`` detect ``delta`` at ``power``.

    The variance of one case's mean difference is ``sigma_between**2 + 2 *
    sigma_within**2 / repeats``. ``sigma_between`` is the spread of the case effect
    and does not shrink as a case is repeated; ``sigma_within`` is the standard
    deviation of one trial. Their ratio is the intraclass correlation
    ``sigma_between**2 / (sigma_between**2 + sigma_within**2)``.

    Returns ``None`` when the between-case spread alone is already larger than the
    variance these cases can detect: more repeats cannot reach ``power``.

    Raises:
        ValueError: a parameter is not finite, a standard deviation is negative, or
            ``alpha`` or ``power`` is outside (0, 1).
    """
    return _repeats_for_effect(
        delta, cases, sigma_between, sigma_within, alpha, power, strict_boundary=False
    )


def _repeats_for_effect(
    delta: float,
    cases: int,
    sigma_between: float,
    sigma_within: float,
    alpha: float,
    power: float,
    *,
    strict_boundary: bool,
) -> int | None:
    effect = _finite_number("delta", delta)
    if effect == 0.0:
        return None
    count = _count("cases", cases)
    if count < 1:
        return None
    between = _finite_number("sigma_between", sigma_between)
    within = _finite_number("sigma_within", sigma_within)
    if between < 0.0 or within < 0.0:
        raise ValueError("standard deviations must be non-negative")
    alpha = _open_unit("alpha", alpha)
    power = _open_unit("power", power)
    z_value = normal_quantile(1.0 - alpha / 2.0) + normal_quantile(power)
    budget = effect * effect * count / (z_value * z_value)
    floor = between * between
    if floor > budget:
        return None
    if within == 0.0:
        return 1
    if budget == floor:
        # Positive within-case noise never reaches the floor exactly, and a squared
        # effect too small for a float leaves no budget at all.
        return None if strict_boundary else 1
    needed = 2.0 * within * within / (budget - floor)
    if not math.isfinite(needed):
        return None
    return max(1, math.ceil(needed - 1e-9))


def suggested_repeats(
    baseline: Sequence[Sequence[float]],
    candidate: Sequence[Sequence[float]],
    delta: float,
    *,
    alpha: float,
    power: float = 0.8,
) -> int | None:
    """Repeats per case that would detect ``delta`` with the cases already run.

    The within-trial deviation is pooled from cases that were repeated, and the
    between-case deviation is what remains in the case-mean differences. Returns
    ``None`` when that split cannot be seen, when more repeats cannot close the gap,
    or when every case already has at least that many trials. ``delta`` is the
    smallest effect to detect; the comparison passes the effect it observed.

    Raises:
        ValueError: a trial value or ``delta`` is not finite, or ``alpha`` or
            ``power`` is outside (0, 1).
    """
    spread = _paired_variance(baseline, candidate)
    if spread is None:
        return None
    needed = repeats_for_effect(
        delta,
        cases=spread.cases,
        sigma_between=spread.sigma_between,
        sigma_within=spread.sigma_within,
        alpha=alpha,
        power=power,
    )
    if needed is None or needed <= spread.current_repeats:
        return None
    return needed


def plan_repeats(
    baseline: Sequence[Sequence[float]],
    candidate: Sequence[Sequence[float]],
    delta: float,
    *,
    alpha: float,
    power: float = 0.8,
) -> tuple[int | None, MinEffectRepeatsStatus]:
    """Plan repeats even when the current design already reaches the target."""
    spread = _paired_variance(baseline, candidate)
    if spread is None or spread.sigma_between == spread.sigma_within == 0.0:
        return None, MinEffectRepeatsStatus.INSUFFICIENT_VARIANCE
    needed = _repeats_for_effect(
        delta,
        spread.cases,
        spread.sigma_between,
        spread.sigma_within,
        alpha,
        power,
        strict_boundary=True,
    )
    if needed is None:
        if spread.sigma_between == 0.0:
            # Without a between-case floor, only an effect too small for a float fails.
            return None, MinEffectRepeatsStatus.INSUFFICIENT_VARIANCE
        return None, MinEffectRepeatsStatus.MORE_CASES
    if needed <= spread.current_repeats:
        return needed, MinEffectRepeatsStatus.ENOUGH
    return needed, MinEffectRepeatsStatus.MORE_REPEATS


def _paired_variance(
    baseline: Sequence[Sequence[float]],
    candidate: Sequence[Sequence[float]],
) -> _PairedVariance | None:
    if len(baseline) != len(candidate):
        raise ValueError("baseline and candidate must list the same cases")
    within_variance, degrees = _pooled_within((*baseline, *candidate))
    if degrees == 0:
        return None
    differences: list[float] = []
    noises: list[float] = []
    repeats: list[int] = []
    for left, right in zip(baseline, candidate, strict=True):
        left_values = _trial_values(left)
        right_values = _trial_values(right)
        if not left_values or not right_values:
            raise ValueError("a case has no trials")
        differences.append(
            sum(right_values) / len(right_values) - sum(left_values) / len(left_values)
        )
        noises.append(within_variance * (1.0 / len(left_values) + 1.0 / len(right_values)))
        repeats.append(min(len(left_values), len(right_values)))
    if len(differences) < 2:
        return None
    observed = statistics.variance(differences)
    between_variance = max(0.0, observed - statistics.fmean(noises))
    return _PairedVariance(
        cases=len(differences),
        sigma_between=math.sqrt(between_variance),
        sigma_within=math.sqrt(within_variance),
        current_repeats=min(repeats),
    )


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


def _pooled_within(groups: Sequence[Sequence[float]]) -> tuple[float, int]:
    weighted = 0.0
    degrees = 0
    for group in groups:
        values = _trial_values(group)
        if len(values) < 2:
            continue
        weighted += statistics.variance(values) * (len(values) - 1)
        degrees += len(values) - 1
    if degrees == 0:
        return 0.0, 0
    return weighted / degrees, degrees


def _trial_values(group: Sequence[float]) -> tuple[float, ...]:
    values = tuple(float(value) for value in group)
    if any(not math.isfinite(value) for value in values):
        raise ValueError("trial values must be finite")
    return values


def _finite_number(name: str, value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ValueError(f"{name} must be finite")
    number = float(value)
    if not math.isfinite(number):
        raise ValueError(f"{name} must be finite")
    return number


def _count(name: str, value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be a positive integer")
    return value


def _open_unit(name: str, value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ValueError(f"{name} must be between 0 and 1")
    number = float(value)
    if not math.isfinite(number) or not 0.0 < number < 1.0:
        raise ValueError(f"{name} must be between 0 and 1")
    return number
