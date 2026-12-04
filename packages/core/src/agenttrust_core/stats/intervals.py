"""Wilson intervals, normal and t quantiles, and the expanded percentile.

The t quantile is computed here, from the regularized incomplete beta function, so the
core does not depend on scipy. Tests check it against scipy.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from statistics import NormalDist

import numpy as np
import numpy.typing as npt

__all__ = [
    "expanded_percentile",
    "expansion_factor",
    "normal_quantile",
    "proportion_cases",
    "student_t_quantile",
    "wilson_bounds",
    "wilson_interval",
]

_PROPORTION_CASE_LIMIT = 10_000
_ORDERING_OPS = frozenset({">=", ">", "<=", "<"})

_BETA_ITERATIONS = 200
_BETA_EPSILON = 3.0e-14
_BETA_TINY = 1.0e-300
_T_BISECTION_STEPS = 80


def normal_quantile(probability: float) -> float:
    """Quantile of the standard normal distribution."""
    probability = _open_unit_interval("probability", probability)
    return NormalDist().inv_cdf(probability)


def student_t_quantile(probability: float, degrees: float) -> float:
    """Quantile of Student's t with ``degrees`` degrees of freedom.

    Raises:
        ValueError: ``probability`` is outside (0, 1) or ``degrees`` is not positive.
    """
    probability = _open_unit_interval("probability", probability)
    degrees = _positive_degrees(degrees)
    if probability == 0.5:
        return 0.0
    if probability < 0.5:
        return -_positive_t_quantile(1.0 - probability, float(degrees))
    return _positive_t_quantile(probability, float(degrees))


def expansion_factor(cases: int, confidence: float) -> float:
    """How far an expanded percentile endpoint sits beyond the plain percentile.

    The factor is ``sqrt(n / (n - 1)) * t(n - 1) / z`` at the requested confidence.
    With fewer than two cases the t quantile is undefined and the factor is 1.
    """
    confidence = _open_unit_interval("confidence", confidence)
    cases = _positive_int("cases", cases)
    if cases < 2:
        return 1.0
    tail = 1.0 - (1.0 - confidence) / 2.0
    t_critical = student_t_quantile(tail, cases - 1)
    z_critical = normal_quantile(tail)
    return math.sqrt(cases / (cases - 1)) * t_critical / z_critical


def expanded_percentile(
    estimate: float,
    samples: Sequence[float] | npt.NDArray[np.float64],
    *,
    confidence: float,
    cases: int,
) -> tuple[float, float]:
    """Percentile interval widened away from ``estimate``.

    The plain percentile endpoints are pushed away from the estimate by
    :func:`expansion_factor`. An endpoint that lands on the wrong side of the
    estimate stays at the estimate, so the interval always contains it. When every
    resample equals the estimate the interval is that single point.

    Raises:
        ValueError: ``samples`` is empty or a value is not finite.
    """
    estimate = _finite_real("estimate", estimate)
    values = np.asarray(samples, dtype=np.float64)
    if values.ndim != 1 or values.size == 0:
        raise ValueError("samples must be a non-empty sequence")
    if not np.all(np.isfinite(values)):
        raise ValueError("samples must be finite")
    alpha = 1.0 - _open_unit_interval("confidence", confidence)
    low_q, high_q = np.quantile(values, [alpha / 2.0, 1.0 - alpha / 2.0])
    factor = expansion_factor(cases, confidence)
    low = float(estimate) - factor * max(0.0, float(estimate) - float(low_q))
    high = float(estimate) + factor * max(0.0, float(high_q) - float(estimate))
    return low, high


def proportion_cases(proportion: float, threshold: float, op: str, confidence: float) -> int | None:
    """Smallest case count whose Wilson interval at ``proportion`` clears ``threshold``.

    The interval uses the same observed proportion, rounded to a whole number of
    successes. Returns ``None`` when ``proportion`` sits on the threshold or on the
    unacceptable side, when ``op`` is not an ordering operator, or when the count
    would exceed 10 000.

    Raises:
        ValueError: ``confidence`` is outside (0, 1).
    """
    if op not in _ORDERING_OPS or not _unit_interval(proportion) or not _unit_interval(threshold):
        return None
    if not _point_is_acceptable(proportion, threshold, op):
        return None
    for cases in range(1, _PROPORTION_CASE_LIMIT + 1):
        successes = min(cases, max(0, round(proportion * cases)))
        low, high = wilson_interval(successes, cases, confidence)
        if _interval_is_acceptable(low, high, threshold, op):
            return cases
    return None


def wilson_interval(successes: int, n: int, confidence: float) -> tuple[float, float]:
    """Wilson score interval for a binomial proportion.

    Raises:
        ValueError: ``n`` is not positive, ``successes`` is outside ``0..n``, or
            ``confidence`` is outside (0, 1).
    """
    successes = _strict_int("successes", successes)
    n = _strict_int("n", n)
    if n <= 0:
        raise ValueError("wilson interval of no trials")
    if successes < 0 or successes > n:
        raise ValueError("successes must be between 0 and n")
    return wilson_bounds(successes / n, n, confidence)


def wilson_bounds(proportion: float, n: float, confidence: float) -> tuple[float, float]:
    """Wilson score interval for ``proportion`` observed over ``n`` trials.

    ``n`` need not be whole: an effective sample size, smaller than the number of
    trials when they are correlated, gives the interval those trials support. The
    bounds always lie in [0, 1] and contain ``proportion``.

    Raises:
        ValueError: ``proportion`` is outside [0, 1], ``n`` is not a positive finite
            number, or ``confidence`` is outside (0, 1).
    """
    if not _unit_interval(proportion):
        raise ValueError("proportion must be between 0 and 1")
    size = _finite_real("n", n)
    if size <= 0.0:
        raise ValueError("wilson interval of no trials")
    proportion = float(proportion)
    z = normal_quantile(1.0 - (1.0 - _open_unit_interval("confidence", confidence)) / 2.0)
    z_squared = z * z
    denominator = 1.0 + z_squared / size
    center = (proportion + z_squared / (2.0 * size)) / denominator
    margin = (
        z
        * math.sqrt(proportion * (1.0 - proportion) / size + z_squared / (4.0 * size * size))
        / denominator
    )
    # The score interval contains the observed proportion. The last step only
    # corrects a rounding error that can leave an endpoint an ulp short of it.
    low = min(proportion, max(0.0, center - margin))
    high = max(proportion, min(1.0, center + margin))
    return low, high


def _unit_interval(value: object) -> bool:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return False
    number = float(value)
    return math.isfinite(number) and 0.0 <= number <= 1.0


def _point_is_acceptable(proportion: float, threshold: float, op: str) -> bool:
    """``proportion`` is strictly on the acceptable side of ``threshold``."""
    if op in (">=", ">"):
        return proportion > threshold
    return proportion < threshold


def _interval_is_acceptable(low: float, high: float, threshold: float, op: str) -> bool:
    if op == ">=":
        return low >= threshold
    if op == ">":
        return low > threshold
    if op == "<=":
        return high <= threshold
    return high < threshold


def _open_unit_interval(name: str, value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ValueError(f"{name} must be between 0 and 1")
    number = float(value)
    if not math.isfinite(number) or not 0.0 < number < 1.0:
        raise ValueError(f"{name} must be between 0 and 1")
    return number


def _strict_int(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an int")
    return value


def _finite_real(name: str, value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ValueError(f"{name} must be finite")
    number = float(value)
    if not math.isfinite(number):
        raise ValueError(f"{name} must be finite")
    return number


def _positive_degrees(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ValueError("degrees of freedom must be positive")
    degrees = float(value)
    if not math.isfinite(degrees) or degrees <= 0.0:
        raise ValueError("degrees of freedom must be positive")
    return degrees


def _positive_int(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{name} must be a positive int")
    return value


def _positive_t_quantile(probability: float, degrees: float) -> float:
    low = 0.0
    high = 1.0
    while _student_t_cdf(high, degrees) < probability:
        high *= 2.0
        if high > 1.0e8:
            break
    for _ in range(_T_BISECTION_STEPS):
        mid = (low + high) / 2.0
        if _student_t_cdf(mid, degrees) < probability:
            low = mid
        else:
            high = mid
    quantile = (low + high) / 2.0
    for _ in range(4):
        density = _student_t_pdf(quantile, degrees)
        if density <= 0.0:
            break
        step = (_student_t_cdf(quantile, degrees) - probability) / density
        if not math.isfinite(step) or abs(step) > quantile:
            break
        updated = quantile - step
        if not low <= updated <= high:
            break
        quantile = updated
    return quantile


def _student_t_cdf(t: float, degrees: float) -> float:
    """CDF of Student's t via the regularized incomplete beta function."""
    if t == 0.0:
        return 0.5
    x = degrees / (degrees + t * t)
    tail = 0.5 * _regularized_incomplete_beta(degrees / 2.0, 0.5, x)
    if t > 0.0:
        return 1.0 - tail
    return tail


def _student_t_pdf(t: float, degrees: float) -> float:
    log_density = (
        math.lgamma((degrees + 1.0) / 2.0)
        - math.lgamma(degrees / 2.0)
        - 0.5 * math.log(degrees * math.pi)
        - 0.5 * (degrees + 1.0) * math.log1p((t * t) / degrees)
    )
    return math.exp(log_density)


def _regularized_incomplete_beta(a: float, b: float, x: float) -> float:
    """Regularized incomplete beta ``I_x(a, b)`` (Numerical Recipes)."""
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    log_beta = math.lgamma(a) + math.lgamma(b) - math.lgamma(a + b)
    front = math.exp(a * math.log(x) + b * math.log1p(-x) - log_beta)
    if x < (a + 1.0) / (a + b + 2.0):
        return front * _beta_continued_fraction(a, b, x) / a
    return 1.0 - front * _beta_continued_fraction(b, a, 1.0 - x) / b


def _beta_continued_fraction(a: float, b: float, x: float) -> float:
    qab = a + b
    qap = a + 1.0
    qam = a - 1.0
    c = 1.0
    d = 1.0 / _away_from_zero(1.0 - qab * x / qap)
    result = d
    for m in range(1, _BETA_ITERATIONS + 1):
        m2 = 2 * m
        numerator = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 / _away_from_zero(1.0 + numerator * d)
        c = _away_from_zero(1.0 + numerator / c)
        result *= d * c
        numerator = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 / _away_from_zero(1.0 + numerator * d)
        c = _away_from_zero(1.0 + numerator / c)
        delta = d * c
        result *= delta
        if abs(delta - 1.0) < _BETA_EPSILON:
            return result
    raise ValueError("incomplete beta did not converge")


def _away_from_zero(value: float) -> float:
    """Lentz's guard: a term that vanishes is replaced by a tiny one."""
    return _BETA_TINY if abs(value) < _BETA_TINY else value
