"""Wilson interval at the effective sample size, for 0/1 trials grouped by case."""

from __future__ import annotations

import math

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from agenttrust_core.stats import (
    CaseMean,
    binary_rows,
    case_bootstrap,
    case_data,
    clustered_proportion_interval,
    effective_sample_size,
    wilson_bounds,
    wilson_interval,
)

_ONE_CASE_FAILS = [[0.0, 0.0, 0.0], [1.0, 1.0, 1.0], [1.0, 1.0, 1.0], [1.0, 1.0, 1.0]]
"""The v2 replay of the LangGraph example: 9 of 12 trials, one case failing every trial."""


@pytest.mark.parametrize(
    ("successes", "n", "confidence"),
    [(0, 1, 0.95), (3, 10, 0.95), (12, 12, 0.95), (7, 9, 0.9)],
)
def test_wilson_bounds_match_wilson_interval_on_whole_counts(
    successes: int, n: int, confidence: float
) -> None:
    assert wilson_bounds(successes / n, n, confidence) == wilson_interval(successes, n, confidence)


def test_wilson_bounds_narrow_as_the_effective_size_grows() -> None:
    small = wilson_bounds(0.75, 4.0, 0.95)
    middle = wilson_bounds(0.75, 6.5, 0.95)
    large = wilson_bounds(0.75, 12.0, 0.95)
    assert small[0] < middle[0] < large[0] <= 0.75 <= large[1] < middle[1] < small[1]


@pytest.mark.parametrize(
    ("proportion", "n", "confidence", "message"),
    [
        (-0.1, 4.0, 0.95, "proportion must be between 0 and 1"),
        (1.1, 4.0, 0.95, "proportion must be between 0 and 1"),
        (True, 4.0, 0.95, "proportion must be between 0 and 1"),
        (math.nan, 4.0, 0.95, "proportion must be between 0 and 1"),
        (0.5, 0.0, 0.95, "wilson interval of no trials"),
        (0.5, -1.0, 0.95, "wilson interval of no trials"),
        (0.5, math.inf, 0.95, "n must be finite"),
        (0.5, 4.0, 1.0, "confidence must be between 0 and 1"),
    ],
)
def test_wilson_bounds_reject_bad_input(
    proportion: float, n: float, confidence: float, message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        wilson_bounds(proportion, n, confidence)


def test_binary_rows_needs_a_trial_and_only_zeros_and_ones() -> None:
    assert binary_rows([[1.0, 0.0], [1.0]])
    assert not binary_rows([[1.0, 0.5]])
    assert not binary_rows([[2.0]])
    assert not binary_rows([])
    assert not binary_rows([[]])


def test_all_pass_with_few_cases_keeps_a_width() -> None:
    interval = clustered_proportion_interval([[1.0, 1.0, 1.0]] * 4, confidence=0.95)
    assert interval.estimate == 1.0
    assert interval.high == 1.0
    # Nothing varies, so every trial counts: the Wilson interval of 12 out of 12.
    assert interval.low == pytest.approx(wilson_interval(12, 12, 0.95)[0])
    assert interval.low < 0.9


def test_all_fail_with_few_cases_keeps_a_width() -> None:
    interval = clustered_proportion_interval([[0.0], [0.0]], confidence=0.95)
    assert interval.estimate == 0.0
    assert interval.low == 0.0
    assert interval.high == pytest.approx(wilson_interval(0, 2, 0.95)[1])
    assert interval.high > 0.5


def test_cases_whose_trials_agree_count_once() -> None:
    assert effective_sample_size(_ONE_CASE_FAILS) == 4.0
    interval = clustered_proportion_interval(_ONE_CASE_FAILS, confidence=0.95)
    assert interval.estimate == 0.75
    assert (interval.low, interval.high) == pytest.approx(wilson_interval(3, 4, 0.95))


def test_the_case_bootstrap_left_the_unit_interval_on_the_same_rows() -> None:
    bootstrap = case_bootstrap(case_data(_ONE_CASE_FAILS), CaseMean(), seed=0)
    assert bootstrap.low < 0.0 or bootstrap.high > 1.0
    interval = clustered_proportion_interval(_ONE_CASE_FAILS, confidence=0.95)
    assert 0.0 <= interval.low <= interval.high <= 1.0


def test_one_failed_trial_does_not_raise_the_lower_bound_above_a_perfect_run() -> None:
    perfect = clustered_proportion_interval([[1.0, 1.0, 1.0]] * 4, confidence=0.95)
    one_failure = clustered_proportion_interval(
        [[1.0, 1.0, 1.0]] * 3 + [[1.0, 1.0, 0.0]], confidence=0.95
    )
    assert one_failure.low < perfect.low


def test_unbalanced_cases_use_every_trial_for_the_estimate() -> None:
    interval = clustered_proportion_interval([[1.0], [1.0, 0.0, 0.0]], confidence=0.95)
    assert interval.estimate == pytest.approx(0.5)
    assert interval.low < 0.5 < interval.high


@pytest.mark.parametrize(
    ("rows", "message"),
    [
        ([], "no cases"),
        ([[]], "a case has no trials"),
        ([[1.0, 0.5]], "every trial of a proportion must be 0 or 1"),
        ([[1.0], [math.nan]], "trial values must be finite"),
    ],
)
def test_clustered_interval_rejects_bad_rows(rows: list[list[float]], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        clustered_proportion_interval(rows, confidence=0.95)


def test_clustered_interval_rejects_a_bad_confidence() -> None:
    with pytest.raises(ValueError, match="confidence must be between 0 and 1"):
        clustered_proportion_interval(_ONE_CASE_FAILS, confidence=1.5)


_ROWS = st.lists(
    st.lists(st.sampled_from([0.0, 1.0]), min_size=1, max_size=6),
    min_size=1,
    max_size=12,
)


@settings(max_examples=200, deadline=None)
@given(_ROWS, st.floats(min_value=0.5, max_value=0.999))
def test_bounds_always_lie_in_the_unit_interval_around_the_estimate(
    rows: list[list[float]], confidence: float
) -> None:
    interval = clustered_proportion_interval(rows, confidence=confidence)
    assert 0.0 <= interval.low <= interval.estimate <= interval.high <= 1.0
    assert interval.low < interval.high
