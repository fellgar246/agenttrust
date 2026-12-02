"""Unbiased estimators of pass@k and pass^k.

``pass@k`` is the chance that at least one of ``k`` draws passes. ``pass^k`` is the
chance that every one of them passes. Both are estimated from ``c`` passes in ``n``
trials by counting the subsets of size ``k`` (Chen et al., 2021). The harness calls
them with ``k = n``: every trial of a case, so the estimates are 1 or 0.
"""

from __future__ import annotations

__all__ = ["pass_at_k", "pass_pow_k"]


def pass_at_k(n: int, c: int, k: int) -> float:
    """Unbiased estimate of pass@k: ``1 - C(n - c, k) / C(n, k)``.

    With ``k == n`` this is 1 when any trial passed and 0 when none did. The empty
    draw (``k == 0``) contains no passing trial, so the estimate is 0.

    Raises:
        ValueError: ``n``, ``c`` or ``k`` is not an int, is negative, or ``c`` or
            ``k`` is greater than ``n``.
    """
    trials, passed, draws = _counts(n, c, k)
    return 1.0 - _choose_ratio(trials - passed, trials, draws)


def pass_pow_k(n: int, c: int, k: int) -> float:
    """Unbiased estimate of pass^k: ``C(c, k) / C(n, k)``.

    With ``k == n`` this is 1 only when every trial passed. The empty draw
    (``k == 0``) is a subset of the passes, so the estimate is 1.

    Raises:
        ValueError: ``n``, ``c`` or ``k`` is not an int, is negative, or ``c`` or
            ``k`` is greater than ``n``.
    """
    trials, passed, draws = _counts(n, c, k)
    return _choose_ratio(passed, trials, draws)


def _counts(n: object, c: object, k: object) -> tuple[int, int, int]:
    trials = _count("n", n)
    passed = _count("c", c)
    draws = _count("k", k)
    if passed > trials:
        raise ValueError("c must not be greater than n")
    if draws > trials:
        raise ValueError("k must not be greater than n")
    return trials, passed, draws


def _count(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an int")
    if value < 0:
        raise ValueError(f"{name} must not be negative")
    return value


def _choose_ratio(numerator: int, n: int, k: int) -> float:
    """``C(numerator, k) / C(n, k)``, or 0 when ``numerator < k``.

    The ratio is multiplied one factor at a time. The binomial coefficients
    themselves overflow a float long before this product does.
    """
    if k == 0:
        return 1.0
    if numerator < k:
        return 0.0
    ratio = 1.0
    for offset in range(k):
        ratio *= (numerator - offset) / (n - offset)
    return ratio
