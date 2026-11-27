"""McNemar's exact test against scipy, and Holm adjustment."""

from __future__ import annotations

import itertools

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from scipy.stats import binomtest

from agenttrust_core.stats import holm, mcnemar_exact

_DISCORDANT = [
    (0, 0),
    (1, 0),
    (0, 1),
    (1, 1),
    (3, 1),
    (8, 2),
    (0, 10),
    (6, 6),
    (20, 5),
    (15, 18),
    (0, 40),
]


@pytest.mark.parametrize(("baseline_only", "candidate_only"), _DISCORDANT)
def test_mcnemar_matches_scipy_binomial(baseline_only: int, candidate_only: int) -> None:
    discordant = baseline_only + candidate_only
    got = mcnemar_exact(baseline_only, candidate_only)
    assert got == mcnemar_exact(candidate_only, baseline_only)
    if discordant == 0:
        assert got == 1.0
        return
    reference = binomtest(baseline_only, discordant, 0.5, alternative="two-sided").pvalue
    assert got == pytest.approx(float(reference), rel=1e-12, abs=1e-12)


def test_holm_reference_adjustment() -> None:
    # Sorted raw p: 0.005, 0.01, 0.03, 0.04.
    # Scaled: 0.02, 0.03, 0.06, then 0.04 raised to 0.06 so the sequence stays increasing.
    assert holm([0.01, 0.04, 0.03, 0.005]) == pytest.approx((0.03, 0.06, 0.06, 0.02))


def test_holm_of_one_or_none() -> None:
    assert holm(()) == ()
    assert holm([0.2]) == (0.2,)
    assert holm([0.0, 1.0]) == (0.0, 1.0)


def test_holm_rejects_p_values_outside_the_unit_interval() -> None:
    with pytest.raises(ValueError, match="between 0 and 1"):
        holm([0.1, 1.2])


def test_mcnemar_rejects_negative_counts() -> None:
    with pytest.raises(ValueError, match="non-negative"):
        mcnemar_exact(-1, 2)


@settings(max_examples=50, deadline=None)
@given(
    st.lists(
        st.floats(min_value=0.0, max_value=1.0, allow_nan=False, allow_infinity=False), max_size=12
    )
)
def test_holm_is_monotone_and_at_least_the_raw_p(p_values: list[float]) -> None:
    adjusted = holm(p_values)
    assert all(value >= raw for value, raw in zip(adjusted, p_values, strict=True))
    order = sorted(range(len(p_values)), key=p_values.__getitem__)
    ordered = [adjusted[index] for index in order]
    assert all(left <= right for left, right in itertools.pairwise(ordered))
