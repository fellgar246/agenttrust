"""Paired bootstrap and permutation: McNemar, exact enumeration, determinism."""

from __future__ import annotations

import math

import numpy as np
import numpy.typing as npt
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from scipy.stats import binomtest

from agenttrust_core.harness.metrics import percentile
from agenttrust_core.stats import (
    EXACT_PERMUTATION_LIMIT,
    CaseData,
    CaseMean,
    CasePercentile,
    MeanDifference,
    PercentileDifference,
    case_bootstrap,
    case_data,
    mcnemar_exact,
    paired_bootstrap,
    paired_permutation,
)
from agenttrust_core.stats.resampling import (
    DEFAULT_CONFIDENCE,
    DEFAULT_PERMUTATIONS,
    DEFAULT_RESAMPLES,
)

_MEAN = MeanDifference()


def test_defaults_match_the_comparison_method() -> None:
    assert (DEFAULT_CONFIDENCE, DEFAULT_RESAMPLES, DEFAULT_PERMUTATIONS) == (0.95, 2000, 10_000)
    assert EXACT_PERMUTATION_LIMIT == 16


def test_percentile_difference_uses_nearest_rank() -> None:
    baseline = case_data([[1.0, 10.0], [3.0], [8.0, 8.0, 9.0]])
    candidate = case_data([[2.0, 4.0], [5.0, 5.0], [7.0]])
    baseline_values = [1.0, 10.0, 3.0, 8.0, 8.0, 9.0]
    candidate_values = [2.0, 4.0, 5.0, 5.0, 7.0]
    for fraction in (0.5, 0.95, 1.0):
        delta = PercentileDifference(fraction)(baseline, candidate)
        assert delta == percentile(candidate_values, fraction) - percentile(
            baseline_values, fraction
        )


def test_mean_weights_trials_not_cases() -> None:
    baseline = case_data([[0.0, 0.0], [1.0]])
    candidate = case_data([[1.0], [0.0, 0.0, 0.0]])
    assert _MEAN(baseline, candidate) == pytest.approx(0.25 - 1.0 / 3.0)


def test_vectorized_statistics_match_selecting_cases() -> None:
    baseline = case_data([[1.0, 9.0], [3.0], [4.0, 4.0, 8.0]])
    candidate = case_data([[2.0], [5.0, 5.0], [7.0, 1.0]])
    indices = np.array([[0, 0, 1], [2, 1, 0]], dtype=np.int64)
    for statistic in (_MEAN, PercentileDifference(0.95)):
        got = statistic.resampled(baseline, candidate, indices)
        expected = [statistic(baseline.select(row), candidate.select(row)) for row in indices]
        assert got == pytest.approx(expected)


def test_equal_shifts_have_a_degenerate_interval_but_a_real_p_value() -> None:
    baseline = case_data([[0.0], [1.0], [2.0], [3.0]])
    candidate = case_data([[1.0], [2.0], [3.0], [4.0]])
    interval = paired_bootstrap(baseline, candidate, _MEAN, resamples=40, seed=1)
    assert interval.estimate == pytest.approx(1.0)
    assert interval.low == pytest.approx(1.0)
    assert interval.high == pytest.approx(1.0)
    assert paired_permutation(baseline, candidate, _MEAN, permutations=20, seed=1) < 1.0


def test_identical_runs_have_p_one_and_a_zero_interval() -> None:
    data = case_data([[1.0, 2.0], [3.0, 4.0], [0.0]])
    interval = paired_bootstrap(data, data, _MEAN, resamples=20, seed=1)
    assert (interval.estimate, interval.low, interval.high) == (0.0, 0.0, 0.0)
    assert paired_permutation(data, data, _MEAN, permutations=20, seed=1) == 1.0


def test_same_seed_reproduces_the_comparison() -> None:
    baseline = case_data([[0.0, 1.0], [2.0], [0.5, 0.5], [3.0, 1.0]])
    candidate = case_data([[1.0, 1.0], [0.0, 2.0], [0.5], [4.0]])
    kwargs = {"resamples": 50, "seed": 11}
    assert paired_bootstrap(baseline, candidate, _MEAN, **kwargs) == paired_bootstrap(
        baseline, candidate, _MEAN, **kwargs
    )
    perm = {"permutations": 40, "seed": 11}
    assert paired_permutation(baseline, candidate, _MEAN, **perm) == paired_permutation(
        baseline, candidate, _MEAN, **perm
    )


def test_a_python_statistic_matches_the_vectorized_mean() -> None:
    def plain(baseline: CaseData, candidate: CaseData) -> float:
        return _MEAN(baseline, candidate)

    baseline = case_data([[float(i), float(i % 3)] for i in range(6)])
    candidate = case_data([[float((i * 2) % 5)] for i in range(6)])
    assert paired_bootstrap(baseline, candidate, plain, resamples=25, seed=3) == paired_bootstrap(
        baseline, candidate, _MEAN, resamples=25, seed=3
    )
    assert paired_permutation(
        baseline, candidate, plain, permutations=30, seed=3
    ) == paired_permutation(baseline, candidate, _MEAN, permutations=30, seed=3)
    wide_baseline = case_data([[float(i)] for i in range(18)])
    wide_candidate = case_data([[float(i) + 0.5] for i in range(18)])
    assert paired_permutation(
        wide_baseline, wide_candidate, plain, permutations=12, seed=3
    ) == paired_permutation(wide_baseline, wide_candidate, _MEAN, permutations=12, seed=3)


@pytest.mark.parametrize(
    ("baseline_only", "candidate_only", "ties"),
    [(0, 0, 4), (1, 0, 2), (3, 1, 5), (0, 12, 3), (8, 2, 0), (20, 15, 4)],
)
def test_one_binary_trial_matches_mcnemar(
    baseline_only: int, candidate_only: int, ties: int
) -> None:
    baseline_rows = [[1.0]] * baseline_only + [[0.0]] * candidate_only + [[1.0]] * ties
    candidate_rows = [[0.0]] * baseline_only + [[1.0]] * candidate_only + [[1.0]] * ties
    baseline = case_data(baseline_rows)
    candidate = case_data(candidate_rows)
    got = paired_permutation(baseline, candidate, _MEAN, permutations=15, seed=1)
    assert got == paired_permutation(baseline, candidate, _MEAN, permutations=90, seed=4)
    assert got == pytest.approx(mcnemar_exact(baseline_only, candidate_only))
    discordant = baseline_only + candidate_only
    if discordant:
        reference = binomtest(baseline_only, discordant, 0.5, alternative="two-sided").pvalue
        assert got == pytest.approx(float(reference), rel=1e-12, abs=1e-12)


def test_exact_enumeration_matches_an_independent_count() -> None:
    baseline = [[0.0, 1.0], [1.0, 1.0], [0.0, 0.0], [2.0], [1.0, 0.0], [0.0], [3.0, 1.0]]
    candidate = [[1.0, 1.0], [1.0, 1.0], [0.0, 1.0], [0.0], [0.0, 1.0], [2.0, 2.0], [1.0, 1.0]]
    got = paired_permutation(
        case_data(baseline), case_data(candidate), _MEAN, permutations=5, seed=9
    )
    assert got == paired_permutation(
        case_data(baseline), case_data(candidate), _MEAN, permutations=50, seed=2
    )
    assert got == pytest.approx(_enumerated_mean_p(baseline, candidate))


def test_sixteen_differing_cases_are_still_enumerated() -> None:
    baseline = case_data([[0.0]] * 16)
    candidate = case_data([[float(i + 1)] for i in range(16)])
    got = paired_permutation(baseline, candidate, _MEAN, permutations=10, seed=1)
    assert got == paired_permutation(baseline, candidate, _MEAN, permutations=99, seed=8)
    assert got * 2**16 == pytest.approx(round(got * 2**16), abs=1e-6)


def test_seventeen_differing_cases_use_monte_carlo() -> None:
    shifts = (
        0.4,
        -0.7,
        1.1,
        -0.2,
        0.9,
        -1.4,
        0.3,
        -0.8,
        1.5,
        -0.6,
        0.2,
        -1.1,
        0.7,
        -0.4,
        1.2,
        -0.9,
        0.5,
    )
    baseline = case_data([[0.0]] * 17)
    candidate = case_data([[shift] for shift in shifts])
    permutations = 40
    got = paired_permutation(baseline, candidate, _MEAN, permutations=permutations, seed=1)
    extremes = got * (permutations + 1) - 1
    assert extremes == pytest.approx(round(extremes), abs=1e-6)
    seeds = {
        paired_permutation(baseline, candidate, _MEAN, permutations=permutations, seed=seed)
        for seed in range(6)
    }
    assert len(seeds) > 1


def test_different_seeds_change_the_interval() -> None:
    baseline = case_data([[float(i)] for i in range(8)])
    candidate = case_data([[float(i % 3)] for i in range(8)])
    intervals = {
        paired_bootstrap(baseline, candidate, _MEAN, resamples=30, seed=seed) for seed in range(4)
    }
    assert len(intervals) > 1


cases = st.lists(
    st.lists(
        st.floats(min_value=-20, max_value=20, allow_nan=False, allow_infinity=False),
        min_size=1,
        max_size=3,
    ),
    min_size=2,
    max_size=6,
)


@settings(max_examples=25, deadline=None)
@given(cases, cases, st.integers(min_value=0, max_value=10_000))
def test_interval_contains_the_estimate_and_p_is_in_range(
    baseline_cases: list[list[float]], candidate_cases: list[list[float]], seed: int
) -> None:
    n_cases = min(len(baseline_cases), len(candidate_cases))
    baseline = case_data(baseline_cases[:n_cases])
    candidate = case_data(candidate_cases[:n_cases])
    for statistic in (_MEAN, PercentileDifference(0.5)):
        interval = paired_bootstrap(
            baseline, candidate, statistic, confidence=0.9, resamples=30, seed=seed
        )
        assert interval.low <= interval.estimate <= interval.high
    p_value = paired_permutation(baseline, candidate, _MEAN, permutations=20, seed=seed)
    assert 0.0 < p_value <= 1.0


def test_rejects_misaligned_runs_and_bad_counts() -> None:
    baseline = case_data([[0.0], [1.0]])
    candidate = case_data([[0.0]])
    with pytest.raises(ValueError, match="same number of cases"):
        paired_bootstrap(baseline, candidate, _MEAN, seed=0)
    with pytest.raises(ValueError, match="seed"):
        paired_permutation(baseline, baseline, _MEAN, seed=-1)
    with pytest.raises(ValueError, match="at least 1"):
        paired_bootstrap(baseline, baseline, _MEAN, resamples=0, seed=0)
    with pytest.raises(ValueError, match="no cases"):
        case_data([])
    with pytest.raises(ValueError, match="no trials"):
        case_data([[]])
    with pytest.raises(ValueError, match="between 0 and 1"):
        PercentileDifference(0.0)


def _enumerated_mean_p(baseline: list[list[float]], candidate: list[list[float]]) -> float:
    n_cases = len(baseline)

    def delta(mask: int) -> float:
        baseline_sum = candidate_sum = baseline_n = candidate_n = 0.0
        for index in range(n_cases):
            baseline_values, candidate_values = baseline[index], candidate[index]
            if mask & (1 << index):
                baseline_values, candidate_values = candidate_values, baseline_values
            baseline_sum += math.fsum(baseline_values)
            candidate_sum += math.fsum(candidate_values)
            baseline_n += len(baseline_values)
            candidate_n += len(candidate_values)
        return candidate_sum / candidate_n - baseline_sum / baseline_n

    observed = abs(delta(0))
    total = 1 << n_cases
    tolerance = 1e-9 * max(1.0, observed) + 1e-12
    extreme = sum(abs(delta(mask)) + tolerance >= observed for mask in range(total))
    return extreme / total


def test_case_bootstrap_is_deterministic_and_matches_the_pooled_statistic() -> None:
    rows = [[1.0, 0.0], [1.0], [0.0, 0.0, 1.0]]
    data = case_data(rows)
    pooled = [value for row in rows for value in row]
    assert CaseMean()(data) == pytest.approx(sum(pooled) / len(pooled))
    assert CasePercentile(0.95)(data) == percentile(pooled, 0.95)
    first = case_bootstrap(data, CaseMean(), seed=7, resamples=80)
    second = case_bootstrap(data, CaseMean(), seed=7, resamples=80)
    assert first == second
    assert first.low <= first.estimate <= first.high
    other = case_bootstrap(data, CaseMean(), seed=8, resamples=80)
    assert other != first


def test_a_python_one_sample_statistic_matches_the_vectorized_mean() -> None:
    def plain(data: CaseData) -> float:
        return CaseMean()(data)

    data = case_data([[float(i), float(i % 3)] for i in range(6)])
    assert case_bootstrap(data, plain, resamples=25, seed=3) == case_bootstrap(
        data, CaseMean(), resamples=25, seed=3
    )


class _BrokenResample:
    def __init__(self, samples: list[float]) -> None:
        self._samples = samples

    def __call__(self, data: CaseData) -> float:
        return 0.0

    def resampled(self, data: CaseData, indices: npt.NDArray[np.int64]) -> npt.NDArray[np.float64]:
        return np.asarray(self._samples, dtype=np.float64)


@pytest.mark.parametrize("samples", [[0.0], [math.inf, 0.0, 0.0]])
def test_case_bootstrap_rejects_a_wrong_or_infinite_resample(samples: list[float]) -> None:
    data = case_data([[0.0], [1.0]])
    with pytest.raises(ValueError, match="must be finite"):
        case_bootstrap(data, _BrokenResample(samples), resamples=3, seed=0)


@pytest.mark.parametrize("fraction", [0.0, 1.5])
def test_case_percentile_rejects_a_fraction_outside_the_unit_interval(fraction: float) -> None:
    with pytest.raises(ValueError, match="fraction"):
        CasePercentile(fraction)
