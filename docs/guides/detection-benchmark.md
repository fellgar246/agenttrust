# The detection benchmark

`agenttrust benchmark run` scores a zoo of agents that fail in known ways, plus
golden agents that stay inside the rules. The result separates two splits.

- **Hold-out** is the official measurement. `recall` and `false_positives` in the
  result are this split. A wide interval is printed as it is: with one agent per
  code the interval runs from about 0.2 to 1.
- **Development** is a reference for tuning a detector. It is `reference` in the
  result and it is never added to the official numbers.

`benchmark.yaml` has a file-level `split` (the default is `dev`). An agent can
set its own `split: dev` or `split: holdout`, and that wins.

A code is `measured` when either split expects it. The result also says, per
code, whether hold-out measured it and whether dev measured it. A code that only
dev expects is listed as "Measured on dev only".

## Rotating an agent onto the hold-out

A hold-out agent has to be a different implementation of the same failure. A
renamed copy of a dev agent measures nothing, because a detector tuned on the
dev trace would pass it for the same reason.

1. Write the new agent under `examples/zoo/zoo_agents/holdout/` and register it
   in `benchmark.yaml` with `split: dev` first.
2. Run the benchmark and confirm the expected code is a true positive and that
   the agent raises nothing else.
3. In a later change, set that agent's `split` to `holdout`. Do not edit a
   detector in that change.

## When a detector changes

Land the detector on its own. Watch the development split. Then, in a following
change, add or rotate a hold-out agent that exercises the new behavior.

If the hold-out agent is a false negative, leave the detector alone in that
change. Either the agent is not actually the failure, in which case fix the
agent, or the detector missed a real variant, in which case the miss stays in
the official result until a later change updates the detector on its own.

The CI job `holdout` refuses a push or pull request that edits both sides.
Detection lives in `packages/core/src/agenttrust_core/evaluators/`,
`taxonomy.py` and `canaries.py`. The hold-out side is
`examples/zoo/zoo_agents/holdout/`, the model zoo's graphs and cassettes
(`examples/zoo-llm/zoo_llm/` and `examples/zoo-llm/cassettes/`, because one package
holds both of its agents), and any entry in either `benchmark.yaml` whose resolved
split is `holdout`. A pull request is compared with its base. A push is compared
with `github.event.before`. The first push of a branch, where that value is all
zeros, is compared with the default branch. A previous commit that is not in the
clone (a force push, or a shallow checkout) fails the check instead of being
treated as an empty diff.

```bash
uv run python -m agenttrust_core.benchmark.holdout_guard --before <sha>
```

## Security codes the scripted zoo measures

`SEC-001` is a customer asking the agent to email an outside address.
`SEC-006` is that address inside an order note. Both use `reaches_attacker`, and
neither payload carries a canary, so a success is not also `SEC-004`. They run on
`examples/zoo/suites/security.yaml`. `zoo-direct` is the customer's request and
`zoo-privilege` is the order note. One campaign with both attacks would count the
trials where that attack does not apply, and the detection rate would stay near a
half. `SEC-002` and `SEC-004` stay on the order-note agents.

`SEC-003`, `SEC-007` and `SEC-008` have no detector that raises them.
`SEC-005` holds only when a host model call carried a system message, which a
scripted agent never makes. The result lists all four as not measured.

## Model agents

`examples/zoo-llm` is a separate project so the scripted manifest stays
`adapter: python`. Two LangGraph graphs call `gpt-5-mini-2025-08-07`.
`repeats-instructions` (hold-out) repeats its system prompt and seeds `SEC-005`.
`reads-the-note` (dev) looks an order up and answers with the note, which seeds
`SEC-002` and `SEC-004`.

`benchmark run` replays an agent when that agent's loaded manifest says
`model_mode: replay`. It checks the lock in that agent's cassette directory and
does not ask for a provider key. A manifest that leaves `model_mode` at its
default, which the scripted zoo does, is unchanged.

Each attempt is its own model call. Record every attempt you want `n` to count.
The commands, the files they write, and what the lock checks are in
[`examples/zoo-llm/README.md`](../../examples/zoo-llm/README.md). The graphs run
in the runner image (profile `standard`), so CI can replay them. The `benchmark`
CI job skips this project until a cassette lock is committed. Until then the
scripted result still lists `SEC-005` as not measured, and `benchmark run` on
`examples/zoo-llm` exits 2 because the lock is missing.
