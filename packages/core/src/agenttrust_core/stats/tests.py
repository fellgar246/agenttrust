"""Exact McNemar and Holm-Bonferroni adjustment.

McNemar's exact test is the two-sided binomial test of the discordant pairs. With one
binary trial per case it is the paired permutation test, enumerated in closed form.
"""

from __future__ import annotations

import math
from collections.abc import Sequence

__all__ = ["holm", "mcnemar_exact"]


def mcnemar_exact(baseline_only: int, candidate_only: int) -> float:
    """Two-sided exact McNemar p-value of a pair of discordant counts.

    ``baseline_only`` is the number of cases the baseline passes and the candidate
    fails; ``candidate_only`` is the reverse. The p-value is the probability, under a
    fair coin on the discordant cases, of a split at least as unlikely as the one
    observed. With no discordant cases the p-value is 1.

    Raises:
        ValueError: either count is not a non-negative int.
    """
    baseline_only = _count("baseline_only", baseline_only)
    candidate_only = _count("candidate_only", candidate_only)
    discordant = baseline_only + candidate_only
    if discordant == 0:
        return 1.0
    observed = math.comb(discordant, baseline_only)
    as_likely = 0
    for splits in range(discordant + 1):
        ways = math.comb(discordant, splits)
        if ways <= observed:
            as_likely += ways
    return as_likely / (1 << discordant)


def holm(p_values: Sequence[float]) -> tuple[float, ...]:
    """Holm-Bonferroni adjusted p-values, in the input order.

    Adjustment is step-down: the smallest raw p is multiplied by the number of
    tests, the next by one less, and each adjusted value is at least the one before
    it and at most 1. Adjusted values are therefore at least the raw values, and
    they increase with the raw values.

    Raises:
        ValueError: a p-value is not finite or lies outside ``[0, 1]``.
    """
    raw = tuple(_p_value(value) for value in p_values)
    order = sorted(range(len(raw)), key=raw.__getitem__)
    adjusted = [0.0] * len(raw)
    tests = len(raw)
    running = 0.0
    for rank, index in enumerate(order):
        scaled = min(1.0, (tests - rank) * raw[index])
        running = max(running, scaled)
        adjusted[index] = running
    return tuple(adjusted)


def _count(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative int")
    return value


def _p_value(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ValueError("p-values must be between 0 and 1")
    number = float(value)
    if not math.isfinite(number) or not 0.0 <= number <= 1.0:
        raise ValueError("p-values must be between 0 and 1")
    return number
