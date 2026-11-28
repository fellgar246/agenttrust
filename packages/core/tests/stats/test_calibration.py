"""Calibration under a clustered null: false positives and interval coverage.

Each simulated comparison has cases whose success probability differs, and a
per-case effect of +0.25 or -0.25 drawn with equal odds, so the population effect
is zero while every case moves. Trials of a case share its probability, which is
what makes them correlated. The case-level methods should reject about 5% of the
time and cover zero about 95% of the time; treating each trial as independent
covers less, and is the negative control.

The seed is fixed, so the counts are the same on every run. With 4000 replicas a
perfect method lands within one point of 5% and 95% almost always: 1000 replicas
would fail a correct method about one run in seven.
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np
import numpy.typing as npt
import pytest

from agenttrust_core.stats import (
    CaseData,
    CaseMean,
    MeanDifference,
    case_bootstrap,
    case_data,
    paired_bootstrap,
    paired_permutation,
)

pytestmark = pytest.mark.stats

TRIALS = 5
SEED = 20261126
EFFECT = 0.25
ALPHA = 0.05


@dataclass(frozen=True, slots=True)
class _Rates:
    false_positives: float
    coverage: float
    trial_level_coverage: float


def _runs(
    rng: np.random.Generator, cases: int
) -> tuple[npt.NDArray[np.float64], npt.NDArray[np.float64]]:
    baseline_p = rng.uniform(0.3, 0.7, cases)
    candidate_p = baseline_p + rng.choice((-EFFECT, EFFECT), cases)
    baseline = (rng.random((cases, TRIALS)) < baseline_p[:, None]).astype(np.float64)
    candidate = (rng.random((cases, TRIALS)) < candidate_p[:, None]).astype(np.float64)
    return baseline, candidate


def _per_trial(values: npt.NDArray[np.float64]) -> CaseData:
    """Each trial as its own case: the method that ignores clustering."""
    return case_data(values.reshape(-1, 1).tolist())


def _simulate(cases: int, replicas: int) -> _Rates:
    rng = np.random.default_rng(SEED + cases)
    statistic = MeanDifference()
    rejected = covered = trial_covered = 0
    for replica in range(replicas):
        baseline, candidate = _runs(rng, cases)
        left, right = case_data(baseline.tolist()), case_data(candidate.tolist())
        interval = paired_bootstrap(left, right, statistic, seed=replica)
        covered += interval.low <= 0.0 <= interval.high
        rejected += paired_permutation(left, right, statistic, seed=replica) < ALPHA
        naive = paired_bootstrap(
            _per_trial(baseline), _per_trial(candidate), statistic, seed=replica
        )
        trial_covered += naive.low <= 0.0 <= naive.high
    return _Rates(
        false_positives=rejected / replicas,
        coverage=covered / replicas,
        trial_level_coverage=trial_covered / replicas,
    )


def test_a_hundred_cases_reject_at_alpha_and_cover_at_the_confidence_level() -> None:
    rates = _simulate(cases=100, replicas=4000)
    assert 0.04 <= rates.false_positives <= 0.06, rates
    assert 0.94 <= rates.coverage <= 0.96, rates
    assert rates.trial_level_coverage < 0.94, rates


def test_case_bootstrap_covers_the_mean_of_one_run() -> None:
    rng = np.random.default_rng(SEED + 1)
    statistic = CaseMean()
    covered = 0
    replicas = 2000
    cases = 40
    for replica in range(replicas):
        probabilities = rng.uniform(0.3, 0.7, cases)
        values = (rng.random((cases, TRIALS)) < probabilities[:, None]).astype(np.float64)
        interval = case_bootstrap(case_data(values.tolist()), statistic, seed=replica)
        covered += interval.low <= float(probabilities.mean()) <= interval.high
    rate = covered / replicas
    # The expanded percentile is slightly conservative for one run.
    assert 0.94 <= rate <= 0.985, rate


def test_twenty_cases_stay_close_and_the_test_is_not_liberal() -> None:
    # With few cases the expanded percentile still covers about 95%. The permutation
    # test is exact over the differing cases and errs on the conservative side.
    rates = _simulate(cases=20, replicas=2000)
    assert rates.false_positives <= 0.06, rates
    assert 0.935 <= rates.coverage <= 0.965, rates
    assert rates.trial_level_coverage < 0.935, rates
