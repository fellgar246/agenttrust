"""Type I error of looking again at the mean rate of a fixed set of cases.

The case probabilities differ, and their average is exactly the threshold. A false
pass is a look whose interval lies on the acceptable side of ``>=``; a false fail
is a look whose interval lies on the other side. The type I error is the share of
simulations in which either happens at any look, from the original run through the
extra rounds that fit in the budget. Alpha is ``1 - confidence`` (0.05 at 95%):
the sequences are built so this probability is at most alpha. The check allows one
extra percentage point for Monte Carlo error. It does not require the error to
reach alpha, because a valid sequence may be conservative. With 4000 simulations a
rate near 5% has a standard error of about 0.34 points, so one point is about
three standard errors.

A five-point effect uses the same cases shifted up by 0.05. Among the procedures
whose type I error is at most alpha plus one point, the one with the smaller
expected number of extra trials is the one the rerun calls. Two that land within
a round of each other count as tied, and the betting sequence wins a tie. A Wilson
interval recomputed at every look is only a reference: peeking inflates its error,
so it is not a candidate. A t interval on the case means is the other estimand,
the one that treats the cases as a sample from a larger population. The spread
between cases remains after every trial, and a five-point effect stays inside it.
"""

from __future__ import annotations

import math
import warnings
from dataclasses import dataclass

import numpy as np
import pytest
from sequential_candidates import betting_prefix_bounds, sprt_cumulative_ratio, sprt_scale

from agenttrust_core.stats.intervals import normal_quantile, student_t_quantile
from agenttrust_core.stats.sequential import PROCEDURE, robbins_prefix_bounds

pytestmark = pytest.mark.stats

REPLICAS = 4000
CASES = 20
INITIAL = 5
TOTAL_ROUNDS = 80
GATE_EXTRA = 200
THRESHOLD = 0.5
SPREAD = 0.25
EFFECT = 0.05
CONFIDENCE = 0.95
ALPHA = 1.0 - CONFIDENCE
SEED = 20261212
_TIE_TRIALS = CASES


@dataclass(frozen=True, slots=True)
class _Procedure:
    name: str
    type_i: float
    false_pass: float
    false_fail: float
    power: float
    extra: float
    power_at_gate: float
    extra_at_gate: float
    candidate: bool
    priority: int


def _rates(rng: np.random.Generator, center: float) -> np.ndarray:
    noise = rng.uniform(-SPREAD, SPREAD, size=(REPLICAS, CASES))
    noise -= noise.mean(axis=1, keepdims=True)
    return center + noise


def _rounds(rng: np.random.Generator, rates: np.ndarray) -> np.ndarray:
    return rng.random((REPLICAS, CASES, TOTAL_ROUNDS)) < rates[:, :, None]


def _looks(
    lower: np.ndarray, upper: np.ndarray, extra_rounds: int
) -> tuple[np.ndarray, np.ndarray]:
    start = INITIAL - 1
    return lower[:, start : INITIAL + extra_rounds], upper[:, start : INITIAL + extra_rounds]


def _first(lower: np.ndarray, upper: np.ndarray) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    passed = lower >= THRESHOLD
    failed = upper < THRESHOLD
    decided = passed | failed
    any_decided = decided.any(axis=1)
    first = np.argmax(decided, axis=1)
    index = np.arange(lower.shape[0])
    is_pass = any_decided & passed[index, first]
    is_fail = any_decided & failed[index, first]
    rounds = np.where(any_decided, first, lower.shape[1] - 1).astype(np.float64)
    return is_pass, is_fail, rounds * CASES


def _wilson(round_means: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    z = normal_quantile(1.0 - ALPHA / 2.0)
    z_squared = z * z
    rounds = np.arange(1, round_means.shape[1] + 1, dtype=np.float64)
    size = CASES * rounds
    estimate = np.cumsum(round_means, axis=1) / rounds
    denominator = 1.0 + z_squared / size
    center = (estimate + z_squared / (2.0 * size)) / denominator
    margin = (
        z
        * np.sqrt(estimate * (1.0 - estimate) / size + z_squared / (4.0 * size * size))
        / denominator
    )
    return np.clip(center - margin, 0.0, 1.0), np.clip(center + margin, 0.0, 1.0)


def _population(draws: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    """t interval for a new case, recomputed after every round."""
    critical = student_t_quantile(1.0 - ALPHA / 2.0, CASES - 1)
    cumulative = np.cumsum(draws, axis=2)
    lower = np.empty((REPLICAS, TOTAL_ROUNDS))
    upper = np.empty((REPLICAS, TOTAL_ROUNDS))
    scale = critical / math.sqrt(CASES)
    for round_index in range(TOTAL_ROUNDS):
        means = cumulative[:, :, round_index] / (round_index + 1)
        center = means.mean(axis=1)
        half = scale * means.std(axis=1, ddof=1)
        lower[:, round_index] = center - half
        upper[:, round_index] = center + half
    return lower, upper


def _sprt_bounds(draws: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    """Map Wald's ratio onto an interval so the same rule can read it.

    Continuing fills the whole [0, 1] range, so the ordering rule keeps going.
    Crossing the upper boundary sets the lower end to the threshold; crossing
    the lower boundary sets the upper end to it. The stored SPRT decision uses
    the indifference edges instead. This shape is only for the shared tally.
    """
    scale = sprt_scale(THRESHOLD, confidence=CONFIDENCE)
    ratio = sprt_cumulative_ratio(
        draws.sum(axis=1),
        cases=CASES,
        threshold=THRESHOLD,
        indifference=scale.higher_rate - THRESHOLD,
    )
    lower = np.zeros(ratio.shape)
    upper = np.ones(ratio.shape)
    lower = np.where(ratio >= scale.high, THRESHOLD, lower)
    upper = np.where(ratio <= scale.low, np.nextafter(THRESHOLD, 0.0), upper)
    return lower, upper


def _extra(effect: tuple[np.ndarray, np.ndarray], extra_rounds: int) -> tuple[float, float]:
    passed, _, trials = _first(*_looks(*effect, extra_rounds))
    return float(passed.mean()), float(trials.mean())


def _type_i(null: tuple[np.ndarray, np.ndarray], extra_rounds: int) -> tuple[float, float, float]:
    passed, failed, _trials = _first(*_looks(*null, extra_rounds))
    return (
        float((passed | failed).mean()),
        float(passed.mean()),
        float(failed.mean()),
    )


def _row(
    name: str,
    null: tuple[np.ndarray, np.ndarray],
    effect: tuple[np.ndarray, np.ndarray],
    *,
    candidate: bool,
    priority: int,
    sim_rounds: int,
    gate_rounds: int,
) -> _Procedure:
    type_i, false_pass, false_fail = _type_i(null, sim_rounds)
    power, extra = _extra(effect, sim_rounds)
    power_at_gate, extra_at_gate = _extra(effect, gate_rounds)
    return _Procedure(
        name,
        type_i,
        false_pass,
        false_fail,
        power,
        extra,
        power_at_gate,
        extra_at_gate,
        candidate,
        priority,
    )


def _simulate() -> tuple[list[_Procedure], float]:
    rng = np.random.default_rng(SEED)
    sim_rounds = TOTAL_ROUNDS - INITIAL
    gate_rounds = GATE_EXTRA // CASES
    null_rates = _rates(rng, THRESHOLD)
    null_draws = _rounds(rng, null_rates)
    effect_rates = _rates(rng, THRESHOLD + EFFECT)
    effect_draws = _rounds(rng, effect_rates)
    population_effect = _population(effect_draws)
    procedures = [
        (
            "betting",
            _prefixes(null_draws, betting=True),
            _prefixes(effect_draws, betting=True),
            True,
            0,
        ),
        (
            "robbins",
            _prefixes(null_draws, betting=False),
            _prefixes(effect_draws, betting=False),
            True,
            1,
        ),
        ("sprt", _sprt_bounds(null_draws), _sprt_bounds(effect_draws), True, 2),
        (
            "fixed Wilson",
            _wilson(null_draws.mean(axis=1)),
            _wilson(effect_draws.mean(axis=1)),
            False,
            9,
        ),
        ("population t", _population(null_draws), population_effect, False, 9),
    ]
    rows = [
        _row(
            name,
            null,
            effect,
            candidate=candidate,
            priority=priority,
            sim_rounds=sim_rounds,
            gate_rounds=gate_rounds,
        )
        for name, null, effect, candidate, priority in procedures
    ]
    last = population_effect[0][:, -1] >= THRESHOLD
    return rows, float(last.mean())


def _prefixes(draws: np.ndarray, *, betting: bool) -> tuple[np.ndarray, np.ndarray]:
    means = draws.mean(axis=1)
    if betting:
        lower, upper = betting_prefix_bounds(means, confidence=CONFIDENCE)
    else:
        lower, upper = robbins_prefix_bounds(means, cases=CASES, confidence=CONFIDENCE)
    return lower, upper


def _winner(rows: list[_Procedure]) -> str:
    valid = [row for row in rows if row.candidate and row.type_i <= ALPHA + 0.01]
    if not valid:
        raise AssertionError(_table(rows))
    closest = min(row.extra for row in valid)
    tied = [row for row in valid if row.extra <= closest + _TIE_TRIALS]
    return min(tied, key=lambda row: row.priority).name


def _table(rows: list[_Procedure]) -> str:
    budget = (TOTAL_ROUNDS - INITIAL) * CASES
    header = (
        f"{'procedure':<14} {'type I':>8} {'false +':>8} {'false -':>8} "
        f"{'power':>8} {'extra':>8} {'power200':>8} {'extra200':>8}"
    )
    lines = [
        f"null at the threshold; power and extra trials are a 5pp effect, "
        f"budget {budget} extra trials and the same censored at {GATE_EXTRA}",
        header,
    ]
    for row in rows:
        lines.append(
            f"{row.name:<14} {row.type_i:8.4f} {row.false_pass:8.4f} {row.false_fail:8.4f} "
            f"{row.power:8.4f} {row.extra:8.1f} {row.power_at_gate:8.4f} {row.extra_at_gate:8.1f}"
        )
    return "\n".join(lines)


def test_the_chosen_sequence_keeps_the_type_i_error_and_stops_sooner() -> None:
    rows, population_power = _simulate()
    table = _table(rows) + f"\npopulation power at the last look: {population_power:.4f}"
    warnings.warn(table, stacklevel=1)
    chosen = _winner(rows)
    assert chosen == PROCEDURE, table
    shipped = next(row for row in rows if row.name == PROCEDURE)
    assert shipped.type_i <= ALPHA + 0.01, table
    fixed = next(row for row in rows if row.name == "fixed Wilson")
    assert fixed.type_i > ALPHA + 0.01, table
    assert population_power < shipped.power, table
