"""Wilson intervals, t quantiles and the expanded percentile, against scipy."""

from __future__ import annotations

import math

import numpy as np
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from scipy.stats import binomtest, norm, t

from agenttrust_core.stats import (
    expanded_percentile,
    expansion_factor,
    normal_quantile,
    student_t_quantile,
    wilson_interval,
)

_WILSON = [
    (0, 1, 0.95),
    (1, 1, 0.95),
    (0, 10, 0.90),
    (3, 10, 0.95),
    (10, 10, 0.99),
    (50, 100, 0.95),
    (1, 1000, 0.95),
]


@pytest.mark.parametrize(("successes", "n", "confidence"), _WILSON)
def test_wilson_matches_scipy(successes: int, n: int, confidence: float) -> None:
    reference = binomtest(successes, n).proportion_ci(confidence_level=confidence, method="wilson")
    low, high = wilson_interval(successes, n, confidence)
    assert (low, high) == pytest.approx((reference.low, reference.high), rel=1e-10, abs=1e-12)


@pytest.mark.parametrize("probability", [0.025, 0.5, 0.8, 0.975, 0.995])
def test_normal_quantile_matches_scipy(probability: float) -> None:
    assert normal_quantile(probability) == pytest.approx(
        float(norm.ppf(probability)), rel=1e-12, abs=1e-12
    )


@pytest.mark.parametrize("probability", [0.8, 0.9, 0.95, 0.975, 0.995])
@pytest.mark.parametrize("degrees", [1, 2, 5, 10, 20, 30, 100, 1000])
def test_student_t_quantile_matches_scipy(probability: float, degrees: int) -> None:
    assert student_t_quantile(probability, degrees) == pytest.approx(
        float(t.ppf(probability, degrees)), rel=1e-8, abs=1e-8
    )
    assert student_t_quantile(1.0 - probability, degrees) == pytest.approx(
        float(t.ppf(1.0 - probability, degrees)), rel=1e-8, abs=1e-8
    )


def test_expansion_factor_is_sqrt_n_times_t_over_z() -> None:
    cases = 20
    confidence = 0.95
    tail = 0.975
    expected = (
        math.sqrt(cases / (cases - 1)) * float(t.ppf(tail, cases - 1)) / float(norm.ppf(tail))
    )
    assert expansion_factor(cases, confidence) == pytest.approx(expected, rel=1e-8)
    assert expansion_factor(1, confidence) == 1.0


def test_expanded_percentile_widens_away_from_the_estimate() -> None:
    estimate = 0.0
    samples = [-2.0, -1.0, 1.0, 2.0]
    confidence = 0.5
    low, high = expanded_percentile(estimate, samples, confidence=confidence, cases=20)
    q_low, q_high = (float(value) for value in np.quantile(samples, [0.25, 0.75]))
    factor = expansion_factor(20, confidence)
    assert low == pytest.approx(estimate - factor * (estimate - q_low))
    assert high == pytest.approx(estimate + factor * (q_high - estimate))
    assert low < q_low < estimate < q_high < high


def test_expanded_percentile_stays_on_the_estimate_when_resamples_are_one_sided() -> None:
    low, high = expanded_percentile(0.0, [1.0, 2.0, 3.0, 4.0], confidence=0.5, cases=10)
    assert low == 0.0
    assert high > 0.0


def test_expanded_percentile_is_degenerate_when_nothing_varies() -> None:
    assert expanded_percentile(1.5, [1.5, 1.5, 1.5], confidence=0.95, cases=8) == (1.5, 1.5)


@pytest.mark.parametrize(
    ("successes", "n", "confidence", "message"),
    [
        (0, 0, 0.95, "no trials"),
        (-1, 10, 0.95, "between 0 and n"),
        (11, 10, 0.95, "between 0 and n"),
        (1, 10, 0.0, "between 0 and 1"),
        (1, 10, 1.0, "between 0 and 1"),
    ],
)
def test_wilson_rejects_bad_input(successes: int, n: int, confidence: float, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        wilson_interval(successes, n, confidence)


@settings(max_examples=40, deadline=None)
@given(
    st.integers(min_value=0, max_value=200),
    st.integers(min_value=1, max_value=200),
    st.floats(min_value=0.5, max_value=0.99, allow_nan=False, allow_infinity=False),
)
def test_wilson_contains_the_proportion(successes: int, n: int, confidence: float) -> None:
    if successes > n:
        successes = n
    low, high = wilson_interval(successes, n, confidence)
    proportion = successes / n
    assert 0.0 <= low <= proportion <= high <= 1.0
