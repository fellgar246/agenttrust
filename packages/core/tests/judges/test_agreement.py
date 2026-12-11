"""Cohen's kappa against known samples, and a bootstrap that repeats."""

from __future__ import annotations

import numpy as np
import pytest

from agenttrust_core.judges.agreement import CohenKappa, _clip, cohen_kappa, kappa_interval
from agenttrust_core.stats.resampling import case_data


def test_perfect_agreement_is_one() -> None:
    labels = [True, True, False, False]
    assert cohen_kappa(labels, labels) == 1


def test_independence_is_zero() -> None:
    human = [True] * 50 + [False] * 50
    judged = [True] * 25 + [False] * 25 + [True] * 25 + [False] * 25
    assert cohen_kappa(human, judged) == 0


def test_systematic_disagreement_is_negative() -> None:
    human = [True, True, False, False]
    judged = [not item for item in human]
    assert cohen_kappa(human, judged) == -1


def test_agreement_on_one_verdict_is_undefined() -> None:
    assert cohen_kappa([True, True, True], [True, True, True]) is None
    assert kappa_interval([False, False], [False, False]) is None


def test_kappa_rejects_a_mismatch_and_an_empty_sample() -> None:
    with pytest.raises(ValueError, match="same number"):
        cohen_kappa([True], [True, False])
    with pytest.raises(ValueError, match="no examples"):
        cohen_kappa([], [])


def test_the_interval_repeats_for_the_same_seed_and_contains_the_estimate() -> None:
    human = [True] * 20 + [False] * 20
    judged = [True] * 15 + [False] * 5 + [True] * 5 + [False] * 15
    first = kappa_interval(human, judged)
    second = kappa_interval(human, judged)
    assert first == second
    assert first is not None
    point, low, high = first
    assert cohen_kappa(human, judged) == pytest.approx(point)
    assert -1 <= low <= point <= high <= 1


def test_a_degenerate_resample_stays_at_the_point_estimate() -> None:
    data = case_data([[1.0, 1.0], [1.0, 0.0], [0.0, 1.0], [0.0, 0.0]])
    point = cohen_kappa([True, True, False, False], [True, False, True, False])
    assert point == 0
    statistic = CohenKappa(point)
    samples = statistic.resampled(data, np.array([[0, 0, 0, 0], [0, 0, 3, 3]]))
    assert samples[0] == point
    assert samples[1] == 1


def test_kappa_of_a_constant_matrix_is_undefined() -> None:
    data = case_data([[1.0, 1.0], [1.0, 1.0]])
    with pytest.raises(ValueError, match="undefined"):
        CohenKappa(1.0)(data)


def test_the_interval_stays_inside_kappa() -> None:
    assert _clip(-1.5, 1.5) == (-1.0, 1.0)
    assert _clip(-0.2, 0.4) == (-0.2, 0.4)
