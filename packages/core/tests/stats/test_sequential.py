"""Decisions from a confidence sequence and from Wald's sequential test."""

from __future__ import annotations

from collections.abc import Callable, Sequence

import numpy as np
import pytest
from sequential_candidates import (
    _intervals_from_survival,
    betting_prefix_bounds,
    sprt_cumulative_ratio,
    sprt_decision,
    sprt_scale,
)

from agenttrust_core.stats.sequential import (
    PROCEDURE,
    SequentialDecision,
    extra_rounds,
    interval_outcome,
    robbins_prefix_bounds,
    sequential_decision,
)

_RANK = {"fail": 0, "continue": 1, "pass": 2}


def _ones(cases: int, rounds: int) -> list[list[int]]:
    return [[1] * rounds for _ in range(cases)]


def _zeros(cases: int, rounds: int) -> list[list[int]]:
    return [[0] * rounds for _ in range(cases)]


def _half(cases: int, rounds: int) -> list[list[int]]:
    """Half the cases always pass, so every round mean is exactly 0.5."""
    return [[0 if case % 2 else 1] * rounds for case in range(cases)]


def test_extra_rounds_drop_a_partial_round() -> None:
    assert extra_rounds(20, 200) == 10
    assert extra_rounds(20, 19) == 0
    assert extra_rounds(20, 0) == 0


def test_the_sequence_matches_its_prefix_bounds_and_does_not_draw() -> None:
    rows = [[1, 0, 1, 1], [0, 1, 1, 0], [1, 1, 0, 1]]
    first = sequential_decision(rows, threshold=0.5, op=">=")
    second = sequential_decision(rows, threshold=0.5, op=">=")
    assert first == second
    assert PROCEDURE == "robbins"
    means = [sum(column) / len(rows) for column in zip(*rows, strict=True)]
    lower, _upper = robbins_prefix_bounds(means, cases=len(rows))
    assert first.lower == pytest.approx(float(lower[-1]))
    assert first.upper == pytest.approx(float(_upper[-1]))
    assert isinstance(first, SequentialDecision)


@pytest.mark.parametrize(
    ("lower", "upper", "op", "outcome"),
    [
        (0.5, 0.8, ">=", "pass"),
        (0.4, 0.5, ">=", "continue"),
        (0.1, 0.4, ">=", "fail"),
        (0.5, 0.5, ">=", "pass"),
        (0.51, 0.8, ">", "pass"),
        (0.5, 0.8, ">", "continue"),
        (0.1, 0.5, ">", "fail"),
        (0.1, 0.5, "<=", "pass"),
        (0.5, 0.6, "<=", "continue"),
        (0.6, 0.8, "<=", "fail"),
        (0.5, 0.5, "<=", "pass"),
        (0.1, 0.49, "<", "pass"),
        (0.4, 0.5, "<", "continue"),
        (0.5, 0.8, "<", "fail"),
        (0.5, 0.5, "<", "fail"),
    ],
)
def test_each_ordering_uses_its_own_side_of_the_interval(
    lower: float, upper: float, op: str, outcome: str
) -> None:
    assert interval_outcome(lower, upper, 0.5, op) == outcome


def test_known_rates_decide_once_the_interval_clears_the_threshold() -> None:
    passed = sequential_decision(_ones(8, 80), threshold=0.9, op=">=")
    assert passed.outcome == "pass"
    assert passed.lower >= 0.9
    failed = sequential_decision(_zeros(8, 5), threshold=0.9, op=">=")
    assert failed.outcome == "fail"
    assert failed.upper < 0.9
    for op in (">=", ">", "<=", "<"):
        assert sequential_decision(_half(4, 8), threshold=0.5, op=op).outcome == "continue"
    early = sequential_decision(_ones(8, 1), threshold=0.99, op=">=")
    assert early.outcome == "continue"


def test_every_operator_agrees_on_a_run_of_successes_or_failures() -> None:
    successes = _ones(10, 12)
    failures = _zeros(10, 12)
    for op in (">=", ">"):
        assert sequential_decision(successes, threshold=0.5, op=op).outcome == "pass"
        assert sequential_decision(failures, threshold=0.5, op=op).outcome == "fail"
    for op in ("<=", "<"):
        assert sequential_decision(successes, threshold=0.5, op=op).outcome == "fail"
        assert sequential_decision(failures, threshold=0.5, op=op).outcome == "pass"


def test_more_successes_never_worsen_a_lower_bound_condition() -> None:
    rows = [[0] * 12 for _ in range(5)]
    rank = _RANK[sequential_decision(rows, threshold=0.6, op=">=").outcome]
    assert rank == _RANK["fail"]
    for case in range(5):
        for trial in range(12):
            rows[case][trial] = 1
            updated = _RANK[sequential_decision(rows, threshold=0.6, op=">=").outcome]
            assert updated >= rank
            rank = updated
    assert rank == _RANK["pass"]


def test_robbins_mixture_matches_its_closed_form_and_clips_to_the_unit_interval() -> None:
    # Four rounds, four cases, every round mean exactly 1/2, confidence 0.95.
    # Proxy 1/16, variance 0.3125, width sqrt(0.3125 * log(2000)) / 4.
    lower, upper = robbins_prefix_bounds([0.5, 0.5, 0.5, 0.5], cases=4)
    assert lower[-1] == pytest.approx(0.11470130145583434)
    assert upper[-1] == pytest.approx(0.8852986985441657)
    clipped_lower, clipped_upper = robbins_prefix_bounds([1.0], cases=1)
    assert float(clipped_lower[-1]) == 0.0
    assert float(clipped_upper[-1]) == 1.0
    batch_lower, batch_upper = robbins_prefix_bounds(
        [[0.5, 0.5, 0.5, 0.5], [1.0, 1.0, 1.0, 1.0]], cases=4
    )
    assert batch_lower.shape == (2, 4)
    assert batch_lower[0, -1] == pytest.approx(float(lower[-1]))
    perfect, perfect_upper = robbins_prefix_bounds([1.0, 1.0, 1.0, 1.0], cases=4)
    assert batch_upper[1, -1] == pytest.approx(float(perfect_upper[-1]))
    assert perfect[-1] <= perfect_upper[-1]


def test_betting_bounds_agree_across_a_batch_and_stay_inside_the_unit_interval() -> None:
    means = [0.25, 0.5, 0.75, 1.0]
    lower, upper = betting_prefix_bounds(means)
    batch_lower, batch_upper = betting_prefix_bounds([means, means])
    assert batch_lower.shape == (2, 4)
    assert batch_lower[0] == pytest.approx(lower)
    assert batch_upper[1] == pytest.approx(upper)
    assert np.all(lower <= upper)
    assert np.all(lower >= 0.0)
    assert np.all(upper <= 1.0)


def test_an_empty_candidate_set_does_not_invent_a_narrow_interval() -> None:
    grid = np.linspace(0.0, 1.0, 5)
    lower, upper = _intervals_from_survival(np.zeros((2, 5), dtype=bool), grid)
    assert lower.tolist() == [0.0, 0.0]
    assert upper.tolist() == [1.0, 1.0]
    alive = np.array([[False, True, True, False, False], [True, True, True, True, True]])
    kept_lower, kept_upper = _intervals_from_survival(alive, grid)
    assert kept_lower[0] == pytest.approx(0.0)
    assert kept_upper[0] == pytest.approx(0.75)
    assert kept_lower[1] == 0.0
    assert kept_upper[1] == 1.0


def test_the_sprt_stops_on_a_long_run_and_describes_the_accepted_side() -> None:
    scale = sprt_scale(0.5)
    assert scale.high == pytest.approx(-scale.low)
    assert scale.lower_rate == pytest.approx(0.475)
    assert scale.higher_rate == pytest.approx(0.525)
    passed = sprt_decision(_ones(10, 4), threshold=0.5, op=">=")
    assert passed.outcome == "pass"
    assert passed.lower == pytest.approx(scale.higher_rate)
    assert passed.upper == 1.0
    failed = sprt_decision(_zeros(10, 4), threshold=0.5, op=">=")
    assert failed.outcome == "fail"
    assert failed.lower == 0.0
    assert failed.upper == pytest.approx(scale.lower_rate)
    waiting = sprt_decision([[1]], threshold=0.5, op=">=")
    assert waiting.outcome == "continue"
    assert sprt_decision([[1]], threshold=0.5, op="<=").outcome == "continue"
    assert waiting.lower == pytest.approx(scale.lower_rate)
    assert waiting.upper == pytest.approx(scale.higher_rate)
    assert sprt_decision(_ones(10, 4), threshold=0.5, op=">").outcome == "pass"
    assert sprt_decision(_ones(10, 4), threshold=0.5, op="<=").outcome == "fail"
    assert sprt_decision(_ones(10, 4), threshold=0.5, op="<").outcome == "fail"
    assert sprt_decision(_zeros(10, 4), threshold=0.5, op="<=").outcome == "pass"
    assert sprt_decision(_zeros(10, 4), threshold=0.5, op="<").outcome == "pass"
    ratio = sprt_cumulative_ratio([2, 0], cases=2, threshold=0.5)
    assert ratio[0] == pytest.approx(2 * scale.success)
    assert ratio[1] == pytest.approx(2 * scale.success + 2 * scale.failure)
    batch = sprt_cumulative_ratio([[2, 0], [0, 2]], cases=2, threshold=0.5)
    assert batch.shape == (2, 2)
    assert batch[0] == pytest.approx(ratio)


@pytest.mark.parametrize(
    ("call", "message"),
    [
        (lambda: extra_rounds(True, 1), "cases must be a positive int"),
        (lambda: extra_rounds(0, 1), "cases must be a positive int"),
        (lambda: extra_rounds(2, True), "max_extra_trials"),
        (lambda: extra_rounds(2, -1), "max_extra_trials"),
        (lambda: interval_outcome(True, 1.0, 0.5, ">="), "lower must be finite"),
        (lambda: interval_outcome(0.0, float("nan"), 0.5, ">="), "upper must be finite"),
        (lambda: interval_outcome(0.8, 0.2, 0.5, ">="), "upper must be at least lower"),
        (lambda: interval_outcome(0.0, 1.0, True, ">="), "threshold"),
        (lambda: interval_outcome(0.0, 1.0, 1.1, ">="), "threshold"),
        (lambda: interval_outcome(0.0, 1.0, float("nan"), ">="), "threshold"),
        (lambda: interval_outcome(0.0, 1.0, 0.5, "=="), "op must be one of"),
        (lambda: sequential_decision([], threshold=0.5, op=">="), "at least one case"),
        (lambda: sequential_decision([[]], threshold=0.5, op=">="), "at least one trial"),
        (
            lambda: sequential_decision([[0, 1], [1]], threshold=0.5, op=">="),
            "same number of trials",
        ),
        (lambda: sequential_decision([[2]], threshold=0.5, op=">="), "trials must be 0 or 1"),
        (lambda: sequential_decision([[True]], threshold=0.5, op=">="), "trials must be 0 or 1"),
        (lambda: sequential_decision([["1"]], threshold=0.5, op=">="), "trials must be 0 or 1"),
        (
            lambda: sequential_decision([[1]], threshold=0.5, op=">=", confidence=0),
            "confidence",
        ),
        (lambda: betting_prefix_bounds([0.5], confidence=0.0), "confidence"),
        (lambda: betting_prefix_bounds([0.5], confidence=1.0), "confidence"),
        (lambda: betting_prefix_bounds([0.5], confidence=True), "confidence"),
        (lambda: betting_prefix_bounds([1.5]), "round means must be between 0 and 1"),
        (lambda: betting_prefix_bounds([float("nan")]), "round means must be between 0 and 1"),
        (lambda: betting_prefix_bounds([]), "non-empty"),
        (lambda: betting_prefix_bounds(np.zeros((1, 0))), "non-empty"),
        (lambda: betting_prefix_bounds(np.zeros((1, 1, 1))), "non-empty"),
        (lambda: robbins_prefix_bounds([0.5], cases=0), "cases must be a positive int"),
        (lambda: robbins_prefix_bounds([0.5], cases=True), "cases must be a positive int"),
        (lambda: sprt_scale(0.5, confidence=0), "confidence"),
        (lambda: sprt_scale(0.5, indifference=0.0), "indifference"),
        (lambda: sprt_scale(0.5, indifference=True), "indifference"),
        (lambda: sprt_scale(0.5, indifference=0.5), "must lie inside"),
        (lambda: sprt_scale(0.0, indifference=0.1), "must lie inside"),
        (lambda: sprt_cumulative_ratio([3], cases=2, threshold=0.5), "between 0 and cases"),
        (lambda: sprt_cumulative_ratio([-1], cases=1, threshold=0.5), "between 0 and cases"),
        (lambda: sprt_cumulative_ratio([1.5], cases=2, threshold=0.5), "whole numbers"),
        (lambda: sprt_cumulative_ratio([float("nan")], cases=1, threshold=0.5), "finite"),
        (lambda: sprt_cumulative_ratio([], cases=1, threshold=0.5), "non-empty"),
        (
            lambda: sprt_decision([[1]], threshold=0.5, op=">=", confidence=1.2),
            "confidence",
        ),
    ],
)
def test_sequential_arguments_are_checked(call: Callable[[], object], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        call()


def test_numpy_trial_values_count_as_zeros_and_ones() -> None:
    rows: Sequence[Sequence[object]] = [[np.int64(1), np.float64(0)], [np.int64(0), np.float64(1)]]
    decision = sequential_decision(rows, threshold=0.5, op=">=", confidence=0.9)
    assert decision.outcome == "continue"


def test_a_batch_of_sprt_counts_keeps_each_run() -> None:
    counts = np.asarray([[1, 1], [0, 0]], dtype=np.int64)
    ratio = sprt_cumulative_ratio(counts, cases=1, threshold=0.5)
    assert ratio.shape == (2, 2)
    assert ratio[0, -1] > 0.0
    assert ratio[1, -1] < 0.0
