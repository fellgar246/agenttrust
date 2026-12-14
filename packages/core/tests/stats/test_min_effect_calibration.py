"""Calibrate repeat planning under a balanced Gaussian random-effects model."""

from __future__ import annotations

import math

import numpy as np
import pytest

from agenttrust_core.models.enums import MinEffectRepeatsStatus
from agenttrust_core.stats import student_t_quantile
from agenttrust_core.stats.clusters import plan_repeats


@pytest.mark.stats
def test_repeats_for_a_user_effect_reach_roughly_eighty_percent_power(record_property) -> None:
    cases = 48
    effect = 0.06
    between = 0.10
    within = 0.18
    alpha = 0.05
    pilot_repeats = 4
    # The balanced pilot has the model's exact pooled within variance and
    # the model's variance of case-mean differences at four repeats.
    residual = within * math.sqrt((pilot_repeats - 1) / pilot_repeats)
    baseline = [(-residual, -residual, residual, residual)] * cases
    variance = between**2 + 2 * within**2 / pilot_repeats
    case_spread = math.sqrt(variance * (cases - 1) / cases)
    candidate = [
        tuple(value + effect + sign * case_spread for value in row)
        for sign, row in zip([-1, 1] * (cases // 2), baseline, strict=True)
    ]
    repeats, status = plan_repeats(baseline, candidate, effect, alpha=alpha)
    assert repeats == 6
    assert status is MinEffectRepeatsStatus.MORE_REPEATS

    # Sample independent case effects and within-case errors at the planned repeat count.
    rng = np.random.default_rng(20261213)
    replicas = 10_000
    case_effects = rng.normal(effect, between, size=(replicas, cases))
    mean_errors = rng.normal(0, within * math.sqrt(2 / repeats), size=(replicas, cases))
    differences = case_effects + mean_errors
    statistic = differences.mean(axis=1) * math.sqrt(cases) / differences.std(axis=1, ddof=1)
    power = float(np.mean(np.abs(statistic) > student_t_quantile(1 - alpha / 2, cases - 1)))
    record_property("planned_repeats", repeats)
    record_property("empirical_power", power)
    assert 0.75 <= power <= 0.85, power
