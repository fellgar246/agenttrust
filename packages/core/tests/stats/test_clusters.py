"""Effective sample size at the ICC extremes, and the suggested-case formula."""

from __future__ import annotations

import math
import statistics
from statistics import NormalDist

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from agenttrust_core.stats import (
    effective_sample_size,
    intraclass_correlation,
    repeats_for_effect,
    suggested_cases,
    suggested_repeats,
)


def test_zero_icc_counts_every_trial() -> None:
    values = [[0.0, 1.0], [1.0, 0.0], [0.5, 0.5]]
    assert intraclass_correlation(values) == 0.0
    assert effective_sample_size(values) == 6.0


def test_perfect_icc_counts_cases() -> None:
    balanced = [[1.0, 1.0], [2.0, 2.0], [3.0, 3.0]]
    unbalanced = [[1.0, 1.0], [2.0, 2.0, 2.0]]
    assert intraclass_correlation(balanced) == 1.0
    assert effective_sample_size(balanced) == 3.0
    assert effective_sample_size(unbalanced) == 2.0


def test_no_variation_and_a_single_case_do_not_shrink_the_sample() -> None:
    assert effective_sample_size([[1.0, 1.0], [1.0, 1.0]]) == 4.0
    assert effective_sample_size([[1.0, 2.0, 3.0]]) == 3.0
    assert effective_sample_size([[1.0], [2.0], [3.0]]) == 3.0


def test_icc_matches_one_way_anova() -> None:
    groups = ([1.0, 2.0, 3.0], [2.0, 2.0, 2.0], [3.0, 4.0, 5.0], [0.0, 2.0])
    counts = [len(group) for group in groups]
    n_cases = len(groups)
    n_trials = sum(counts)
    flat = [value for group in groups for value in group]
    grand = statistics.fmean(flat)
    means = [statistics.fmean(group) for group in groups]
    between = sum(count * (mean - grand) ** 2 for count, mean in zip(counts, means, strict=True))
    within = sum(
        (value - mean) ** 2 for group, mean in zip(groups, means, strict=True) for value in group
    )
    mean_between = between / (n_cases - 1)
    mean_within = within / (n_trials - n_cases)
    group_size = (n_trials - sum(count * count for count in counts) / n_trials) / (n_cases - 1)
    raw = (mean_between - mean_within) / (mean_between + (group_size - 1.0) * mean_within)
    icc = min(1.0, max(0.0, raw))
    mean_trials = n_trials / n_cases
    assert intraclass_correlation(groups) == pytest.approx(icc)
    assert effective_sample_size(groups) == pytest.approx(
        n_trials / (1.0 + (mean_trials - 1.0) * icc)
    )


def test_suggested_cases_follows_the_power_formula() -> None:
    differences = [0.0, 1.0, 2.0, 3.0]
    delta = 0.5
    deviation = statistics.stdev(differences)
    width = NormalDist().inv_cdf(0.975) + NormalDist().inv_cdf(0.8)
    expected = math.ceil((width * deviation / delta) ** 2)
    assert suggested_cases(differences, delta, alpha=0.05) == expected
    assert suggested_cases(differences, -delta, alpha=0.05) == expected


def test_suggested_cases_is_absent_without_spread() -> None:
    assert suggested_cases([1.0, 1.0, 1.0], 1.0, alpha=0.05) is None
    assert suggested_cases([0.0, 1.0], 0.0, alpha=0.05) is None
    assert suggested_cases([1.0], 1.0, alpha=0.05) is None


def test_repeats_for_effect_follows_the_within_and_between_split() -> None:
    delta = 0.2
    cases = 25
    within = 1.0
    between = 0.0
    width = NormalDist().inv_cdf(0.975) + NormalDist().inv_cdf(0.8)
    budget = (delta**2) * cases / width**2
    expected = math.ceil(2.0 * within**2 / budget - 1e-9)
    assert (
        repeats_for_effect(
            delta, cases=cases, sigma_between=between, sigma_within=within, alpha=0.05
        )
        == expected
    )
    assert (
        repeats_for_effect(delta, cases=cases, sigma_between=10.0, sigma_within=within, alpha=0.05)
        is None
    )


def test_suggested_repeats_asks_for_more_when_the_noise_is_inside_the_case() -> None:
    baseline = ([0.0, 1.0], [0.0, 1.0])
    candidate = ([0.2, 1.2], [0.2, 1.2])
    needed = suggested_repeats(baseline, candidate, 0.2, alpha=0.05)
    assert needed is not None
    assert needed > 2


def test_suggested_repeats_is_absent_when_repeats_cannot_help() -> None:
    assert suggested_repeats(([0.0], [0.0]), ([1.0], [1.0]), 1.0, alpha=0.05) is None
    assert (
        suggested_repeats(([0.0, 0.0], [0.0, 0.0]), ([0.0, 0.0], [0.0, 0.0]), 0.0, alpha=0.05)
        is None
    )


def test_suggested_cases_rejects_bad_input() -> None:
    with pytest.raises(ValueError, match="finite"):
        suggested_cases([0.0, math.nan], 1.0, alpha=0.05)
    with pytest.raises(ValueError, match="between 0 and 1"):
        suggested_cases([0.0, 1.0], 1.0, alpha=0.0)


trials = st.lists(
    st.floats(min_value=-20, max_value=20, allow_nan=False, allow_infinity=False),
    min_size=1,
    max_size=5,
)


@settings(max_examples=40, deadline=None)
@given(st.lists(trials, min_size=1, max_size=8))
def test_effective_sample_size_lies_between_cases_and_trials(groups: list[list[float]]) -> None:
    n_eff = effective_sample_size(groups)
    n_cases = len(groups)
    n_trials = sum(len(group) for group in groups)
    assert n_cases - 1e-9 <= n_eff <= n_trials + 1e-9


def test_planning_rejects_the_between_case_floor_with_positive_within_variance(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from agenttrust_core.stats import clusters

    monkeypatch.setattr(clusters, "normal_quantile", lambda _probability: 0.5)
    assert clusters._repeats_for_effect(0.5, 1, 0.5, 0.25, 0.05, 0.8, strict_boundary=True) is None
    assert repeats_for_effect(0.5, cases=1, sigma_between=0.5, sigma_within=0.25, alpha=0.05) == 1
    assert clusters._repeats_for_effect(0.5, 1, 0.5, 0, 0.05, 0.8, strict_boundary=True) == 1


@pytest.mark.parametrize("effect", [1e-161, 1e-180])
def test_planning_an_effect_too_small_for_a_float_is_not_blamed_on_between_case_noise(
    effect: float,
) -> None:
    from agenttrust_core.models.enums import MinEffectRepeatsStatus
    from agenttrust_core.stats.clusters import plan_repeats

    rows = ((0.0, 1.0), (0.0, 1.0))
    count, status = plan_repeats(rows, rows, effect, alpha=0.05)
    assert count is None
    assert status is MinEffectRepeatsStatus.INSUFFICIENT_VARIANCE


def test_legacy_repeat_suggestion_keeps_its_cutoff_and_overflow_behavior() -> None:
    rows = ((0.0, 1.0), (0.0, 1.0))
    assert suggested_repeats(rows, rows, 1e-161, alpha=0.05) is None
