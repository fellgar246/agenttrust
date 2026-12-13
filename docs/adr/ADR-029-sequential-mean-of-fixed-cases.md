# ADR-029 — Robbins sequence for the mean of a fixed set of cases

- Status: Accepted
- Date: 2026-12-12

## Context

A rerun adds trials to cases the suite already contains. It does not draw new cases.
The interval on a stored run is unchanged: a proportion of 0/1 trials grouped by case
still uses the Wilson interval at the effective sample size (ADR-025), and other
metrics still use their own intervals. That interval treats the cases as a sample
from a larger population. When the trials of a case agree, more trials barely shrink
it, so a rerun can spend its whole budget without the interval leaving the threshold.

## Decision

When a rerun is deciding, the estimand is the average of the success probabilities
of the cases already in the condition. A round is one new trial on every case. The
interval after each round is a Robbins normal mixture, clipped to [0, 1]. Hoeffding's
proxy for one round is `1 / (4 * cases)`, and the mixing scale is that same proxy.
The chance that the interval ever excludes the true average is at most `1 - confidence`.

`>=` passes when the lower end is at least the threshold and fails when the upper
end is below it. `>`, `<=` and `<` use the same sides as a fixed interval. Anything
else continues. The original run is the first look. Later looks are complete rounds
only: a budget that cannot fill another round is left unused, so every case keeps
the same number of trials. There is no seed.

Pass-at-k, pass^k and a comparison against a baseline are not this estimand.

## Alternatives considered

- **A betting mixture on the round means.** Also valid at every look, and it does
  not need a variance proxy. It cannot use how many cases were averaged, so the
  same effect takes more trials.
- **Wald's sequential probability ratio test** with an indifference zone around the
  threshold. The gate has no such zone. The test controls the error at the two
  edges of the zone, not when the true average sits on the threshold.
- **Recomputing a fixed interval after every round.** Peeking inflates the error.

## Consequences

- (+) A rerun can decide by adding trials, because only the Bernoulli noise inside
  each case remains.
- (+) A pass from a rerun means the average of these cases clears the threshold.
  It does not mean a new case would.
- (−) The run's own reported interval is a different claim and stays as it is.
  A decision taken by the sequence has to say which claim it is making.
