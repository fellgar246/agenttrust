"""How many cases a Wilson interval needs to clear a threshold."""

from __future__ import annotations

import pytest

from agenttrust_core.stats import proportion_cases, wilson_interval


def test_proportion_cases_is_the_smallest_count_that_clears_the_threshold() -> None:
    found = proportion_cases(1.0, 0.9, ">=", 0.95)
    assert found is not None
    low, _high = wilson_interval(found, found, 0.95)
    assert low >= 0.9
    assert found > 1
    previous, _high = wilson_interval(found - 1, found - 1, 0.95)
    assert previous < 0.9


def test_proportion_cases_grows_as_the_proportion_nears_the_threshold() -> None:
    far = proportion_cases(1.0, 0.5, ">=", 0.95)
    mid = proportion_cases(1.0, 0.9, ">=", 0.95)
    near = proportion_cases(1.0, 0.99, ">=", 0.95)
    assert far is not None
    assert mid is not None
    assert near is not None
    assert far < mid < near
    lower_far = proportion_cases(0.0, 0.5, "<=", 0.95)
    lower_near = proportion_cases(0.0, 0.01, "<=", 0.95)
    assert lower_far is not None
    assert lower_near is not None
    assert lower_far < lower_near


@pytest.mark.parametrize(
    ("proportion", "threshold", "op"),
    [
        (1.0, 0.9, ">"),
        (0.0, 0.2, "<"),
        (0.0, 0.2, "<="),
    ],
)
def test_each_ordering_operator_can_clear(proportion: float, threshold: float, op: str) -> None:
    assert proportion_cases(proportion, threshold, op, 0.95) is not None


@pytest.mark.parametrize(
    ("proportion", "threshold", "op"),
    [
        (0.9, 0.9, ">="),
        (0.8, 0.9, ">="),
        (1.0, 1.0, ">"),
        (0.0, 0.0, "<="),
        (0.2, 0.1, "<="),
        (0.2, 0.2, "<"),
        (1.0, 0.5, "=="),
        (1.5, 0.5, ">="),
        (-0.1, 0.5, ">="),
        (1.0, 1.5, ">="),
        (float("nan"), 0.5, ">="),
        (True, 0.5, ">="),
    ],
)
def test_proportion_cases_is_absent_on_the_wrong_side_or_past_the_cap(
    proportion: object, threshold: object, op: str
) -> None:
    assert proportion_cases(proportion, threshold, op, 0.95) is None  # type: ignore[arg-type]


def test_proportion_cases_is_absent_above_the_cap() -> None:
    assert proportion_cases(1.0, 0.9999, ">=", 0.95) is None


def test_proportion_cases_rejects_a_value_that_is_not_a_number() -> None:
    assert proportion_cases("1", 0.5, ">=", 0.95) is None  # type: ignore[arg-type]
