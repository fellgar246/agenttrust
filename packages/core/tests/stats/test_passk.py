"""pass@k and pass^k: the unbiased subset estimators, including every bad count."""

from __future__ import annotations

import math
from collections.abc import Callable
from itertools import combinations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from agenttrust_core.stats import pass_at_k, pass_pow_k

_Estimate = Callable[[int, int, int], float]


def test_k_equal_to_n_is_any_pass_and_every_pass() -> None:
    assert pass_at_k(5, 0, 5) == 0.0
    assert pass_pow_k(5, 0, 5) == 0.0
    assert (pass_at_k(5, 4, 5), pass_pow_k(5, 4, 5)) == (1.0, 0.0)
    assert (pass_at_k(5, 5, 5), pass_pow_k(5, 5, 5)) == (1.0, 1.0)


def test_empty_draw_is_the_one_empty_subset() -> None:
    assert pass_at_k(5, 3, 0) == 0.0
    assert pass_pow_k(5, 3, 0) == 1.0
    assert pass_at_k(0, 0, 0) == 0.0
    assert pass_pow_k(0, 0, 0) == 1.0


def test_estimators_match_the_binomial_coefficient_ratio() -> None:
    assert pass_pow_k(10, 6, 3) == pytest.approx(math.comb(6, 3) / math.comb(10, 3))
    assert pass_at_k(10, 6, 3) == pytest.approx(1.0 - math.comb(4, 3) / math.comb(10, 3))
    # The product stays finite when the coefficients themselves are huge.
    assert pass_pow_k(1000, 1000, 40) == 1.0
    assert pass_at_k(1000, 0, 40) == 0.0
    assert pass_pow_k(1000, 0, 40) == 0.0


@settings(max_examples=80, deadline=None)
@given(st.data())
def test_estimators_match_every_subset(data: st.DataObject) -> None:
    """For n ≤ 12 the estimate equals the fraction of k-subsets with the property."""
    n = data.draw(st.integers(min_value=0, max_value=12))
    c = data.draw(st.integers(min_value=0, max_value=n))
    k = data.draw(st.integers(min_value=0, max_value=n))
    at_least_one = 0
    all_passed = 0
    total = 0
    for subset in combinations(range(n), k):
        total += 1
        hits = sum(1 for index in subset if index < c)
        if hits:
            at_least_one += 1
        if hits == k:
            all_passed += 1
    assert total == math.comb(n, k)
    assert pass_at_k(n, c, k) == pytest.approx(at_least_one / total)
    assert pass_pow_k(n, c, k) == pytest.approx(all_passed / total)


@pytest.mark.parametrize("estimate", [pass_at_k, pass_pow_k])
@pytest.mark.parametrize(
    ("n", "c", "k", "message"),
    [
        (-1, 0, 0, "n must not be negative"),
        (4, -1, 1, "c must not be negative"),
        (4, 1, -1, "k must not be negative"),
        (4, 5, 1, "c must not be greater than n"),
        (4, 1, 5, "k must not be greater than n"),
        (0, 0, 1, "k must not be greater than n"),
        (True, 1, 1, "n must be an int"),
        (4, 1.0, 1, "c must be an int"),
        (4, 1, False, "k must be an int"),
    ],
)
def test_estimators_reject_bad_counts(
    estimate: _Estimate, n: object, c: object, k: object, message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        estimate(n, c, k)  # type: ignore[arg-type]
