"""Invalid arguments are refused, and numeric edge cases stay finite or say why not."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import numpy as np
import numpy.typing as npt
import pytest

from agenttrust_core.stats import (
    CaseData,
    MeanDifference,
    PercentileDifference,
    case_data,
    expanded_percentile,
    expansion_factor,
    holm,
    intervals,
    intraclass_correlation,
    paired_bootstrap,
    paired_permutation,
    repeats_for_effect,
    student_t_quantile,
    suggested_cases,
    suggested_repeats,
    wilson_interval,
)

_MEAN = MeanDifference()
_PAIR = case_data([[1.0, 0.0], [0.0, 1.0]])
_ANY: Any = None
"""Stands in for a wrong argument type the signature would reject."""


def _empty_case() -> CaseData:
    """A case whose slots are all unused: only a hand-built ``CaseData`` has one."""
    return CaseData(values=np.full((1, 1), np.nan), sums=np.zeros(1), counts=np.zeros(1))


# ---------------------------------------------------------------- intervals


@pytest.mark.parametrize(
    ("call", "message"),
    [
        (lambda: student_t_quantile(0.9, True), "degrees of freedom"),
        (lambda: student_t_quantile(0.9, 0), "degrees of freedom"),
        (lambda: student_t_quantile("0.9", 3), "probability must be between 0 and 1"),  # type: ignore[arg-type]
        (lambda: expansion_factor(0, 0.95), "cases must be a positive int"),
        (lambda: expanded_percentile(0.0, [], confidence=0.95, cases=3), "non-empty"),
        (
            lambda: expanded_percentile(0.0, [[1.0]], confidence=0.95, cases=3),
            "non-empty",
        ),
        (
            lambda: expanded_percentile(0.0, [float("nan")], confidence=0.95, cases=3),
            "samples must be finite",
        ),
        (lambda: expanded_percentile(True, [0.0], confidence=0.95, cases=3), "estimate"),
        (
            lambda: expanded_percentile(float("inf"), [0.0], confidence=0.95, cases=3),
            "estimate",
        ),
        (lambda: wilson_interval(1.0, 2, 0.95), "successes must be an int"),  # type: ignore[arg-type]
    ],
)
def test_interval_arguments_are_checked(call: Callable[[], object], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        call()


def test_the_t_median_is_zero_and_heavy_tails_still_converge() -> None:
    assert student_t_quantile(0.5, 3) == 0.0
    # Under one thousandth of a degree of freedom the quantile is beyond the
    # bracket the search doubles to, and the refinement stops at the bracket.
    assert student_t_quantile(0.75, 0.001) > 1.0e8


def test_the_t_distribution_helpers_cover_both_sides_and_the_bounds() -> None:
    assert intervals._student_t_cdf(0.0, 3.0) == 0.5
    assert intervals._student_t_cdf(-1.0, 3.0) == pytest.approx(
        1.0 - intervals._student_t_cdf(1.0, 3.0)
    )
    assert intervals._regularized_incomplete_beta(2.0, 0.5, 0.0) == 0.0
    assert intervals._regularized_incomplete_beta(2.0, 0.5, 1.0) == 1.0
    assert intervals._away_from_zero(0.0) == intervals._BETA_TINY
    assert intervals._away_from_zero(-2.0) == -2.0


def test_a_density_that_underflows_stops_the_refinement(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(intervals, "_student_t_pdf", lambda _t, _degrees: 0.0)
    assert student_t_quantile(0.975, 10) == pytest.approx(2.2281, abs=1e-3)


def test_an_incomplete_beta_that_does_not_converge_is_an_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(intervals, "_BETA_ITERATIONS", 1)
    with pytest.raises(ValueError, match="did not converge"):
        intervals._regularized_incomplete_beta(5.0, 0.5, 0.3)


# ---------------------------------------------------------------- clusters


@pytest.mark.parametrize(
    ("call", "message"),
    [
        (lambda: suggested_cases([0.1, 0.2], True, alpha=0.05), "delta must be finite"),
        (lambda: suggested_cases([0.1, 0.2], float("nan"), alpha=0.05), "delta must be finite"),
        (lambda: suggested_cases([[0.1]], 0.1, alpha=0.05), "sequence of numbers"),
        (lambda: suggested_cases([float("inf"), 0.0], 0.1, alpha=0.05), "must be finite"),
        (lambda: suggested_cases([0.1, 0.2], 0.1, alpha=True), "alpha must be between"),
        (
            lambda: repeats_for_effect(
                0.1, cases=10, sigma_between=-1.0, sigma_within=1.0, alpha=0.05
            ),
            "non-negative",
        ),
        (
            lambda: repeats_for_effect(
                0.1, cases=True, sigma_between=0.0, sigma_within=1.0, alpha=0.05
            ),
            "cases must be a positive integer",
        ),
        (
            lambda: repeats_for_effect(
                0.1, cases=10, sigma_between=_ANY, sigma_within=1.0, alpha=0.05
            ),
            "sigma_between must be finite",
        ),
        (
            lambda: repeats_for_effect(
                0.1, cases=10, sigma_between=0.0, sigma_within=float("inf"), alpha=0.05
            ),
            "sigma_within must be finite",
        ),
        (lambda: suggested_repeats([[1.0]], [], 0.1, alpha=0.05), "same cases"),
        (
            lambda: suggested_repeats([[1.0, 0.0], []], [[1.0, 1.0], [1.0]], 0.1, alpha=0.05),
            "a case has no trials",
        ),
        (
            lambda: suggested_repeats([[1.0, float("nan")]], [[1.0]], 0.1, alpha=0.05),
            "trial values must be finite",
        ),
        (lambda: intraclass_correlation([]), "no cases"),
        (lambda: intraclass_correlation([[1.0], []]), "a case has no trials"),
        (lambda: intraclass_correlation([[1.0], [float("nan")]]), "trial values must be finite"),
    ],
)
def test_cluster_arguments_are_checked(call: Callable[[], object], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        call()


def test_sizes_that_overflow_are_not_suggested() -> None:
    # Finite inputs whose square overflows: the answer is "no size", not an exception.
    assert suggested_cases([1.0e150, -1.0e150], 1.0e-10, alpha=0.05) is None
    assert (
        repeats_for_effect(1.0, cases=10, sigma_between=0.0, sigma_within=1.0e200, alpha=0.05)
        is None
    )


def test_repeats_need_cases_and_a_noisy_trial() -> None:
    assert repeats_for_effect(0.1, cases=0, sigma_between=0.0, sigma_within=1.0, alpha=0.05) is None
    assert repeats_for_effect(0.1, cases=10, sigma_between=0.0, sigma_within=0.0, alpha=0.05) == 1


def test_one_repeated_case_cannot_split_the_variance() -> None:
    assert suggested_repeats([[1.0, 0.0]], [[1.0, 1.0]], 0.1, alpha=0.05) is None


# ---------------------------------------------------------------- resampling


@dataclass(frozen=True, slots=True)
class _Broken:
    """A statistic whose vectorized forms return the wrong thing."""

    value: float = 0.0
    width: int = 0

    def __call__(self, baseline: CaseData, candidate: CaseData) -> float:
        return self.value

    def resampled(
        self, baseline: CaseData, candidate: CaseData, indices: npt.NDArray[np.int64]
    ) -> npt.NDArray[np.float64]:
        return np.full(self.width, np.nan)

    def swapped(
        self, baseline: CaseData, candidate: CaseData, swaps: npt.NDArray[np.bool_]
    ) -> npt.NDArray[np.float64]:
        return np.zeros(self.width)


def _many_differing() -> tuple[CaseData, CaseData]:
    cases = 20
    return case_data([[0.0]] * cases), case_data([[1.0, 0.0]] * cases)


@pytest.mark.parametrize(
    ("call", "message"),
    [
        (
            lambda: CaseData(values=np.zeros(2), sums=np.zeros(2), counts=np.zeros(2)),
            "one row, one sum and one count",
        ),
        (lambda: case_data([[[1.0]]]), "sequence of trial values"),
        (lambda: case_data([[float("inf")]]), "trial values must be finite"),
        (lambda: PercentileDifference(True), "percentile must be between 0 and 1"),
        (lambda: _MEAN(_empty_case(), _empty_case()), "mean of no trials"),
        (
            lambda: _MEAN.resampled(_empty_case(), _empty_case(), np.zeros((1, 1), np.int64)),
            "mean of no trials",
        ),
        (
            lambda: _MEAN.swapped(_empty_case(), _empty_case(), np.zeros((1, 1), np.bool_)),
            "mean of no trials",
        ),
        (lambda: PercentileDifference(0.5)(_empty_case(), _empty_case()), "no values"),
        (
            lambda: PercentileDifference(0.5).resampled(
                _empty_case(), _empty_case(), np.zeros((1, 1), np.int64)
            ),
            "no values",
        ),
        (lambda: paired_bootstrap(_PAIR, _PAIR, _Broken(), seed=1), "statistic must be finite"),
        (
            lambda: paired_permutation(*_many_differing(), _Broken(), seed=1),
            "statistic must be finite",
        ),
        (
            lambda: paired_bootstrap(_PAIR, _PAIR, _Broken(float("inf")), seed=1),
            "statistic must be finite",
        ),
        (
            lambda: paired_bootstrap(_PAIR, _PAIR, _MEAN, resamples=True, seed=1),
            "resamples must be an int",
        ),
        (lambda: paired_bootstrap(_PAIR, _PAIR, _MEAN, seed=_ANY), "seed must be"),
        (lambda: holm([True]), "p-values must be between 0 and 1"),
    ],
)
def test_resampling_arguments_are_checked(call: Callable[[], object], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        call()
