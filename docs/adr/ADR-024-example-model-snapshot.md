# ADR-024 — `gpt-5-mini-2025-08-07` as the model of the LangGraph example
- Status: Accepted
- Date: 2026-11-30

## Status update

OpenAI retired `gpt-5-mini-2025-08-07` on December 11, 2026. The original choice
now applies to replay of the historical v1 and v2 cassettes. The practice of
pinning a dated snapshot still applies. The refreshed refund judge and its
agent use `gpt-5.4-mini-2026-03-17` in a separate profile, and the model zoo uses
the same snapshot with its own recordings. See the
[LangGraph example](../../examples/langgraph-support/README.md#new-recordings)
and [OpenAI retirement schedule](https://developers.openai.com/api/docs/deprecations).

## Context
`examples/langgraph-support/` shows a LangGraph agent with a real model under AgentTrust. Its cassettes are committed, and CI replays them on every change without an API key. A recording is only valid for the model that produced it. A model alias such as `gpt-5-mini` can point to a new version at any time, and a recording made under the alias would no longer describe what the alias answers. The example needs a model that AgentTrust can call today (the gateway has an OpenAI provider), is cheap enough to record often, calls tools reliably, and has a published price, so that the run reports a cost.

## Decision
- **OpenAI `gpt-5-mini`, pinned to the snapshot `gpt-5-mini-2025-08-07`** as `agent.model.name`, and the same snapshot for the `default` judge.
- **Its price comes from the built-in table**: 0.25 USD per million input tokens and 2.00 USD per million output tokens, as published on 2025-08-07. A dated snapshot uses the price of its base name, so `validate` raises no `CFG-W08`.
- **Parameters**: only `max_tokens: 4096`. GPT-5 models are reasoning models: their reasoning tokens count toward `max_completion_tokens`, and they only accept the default temperature, so the example sets none.
- **The cassettes are recorded again when the snapshot changes**, or when a change to the graph, the prompt, the suite or the attack changes the requests. A replay that finds no recording for a request leaves the trial in error, which makes a stale cassette visible in CI.

## Alternatives considered
- **The `gpt-5-mini` alias**: always the current version, but the committed cassettes would drift from what the alias answers.
- **`gpt-5.4-mini`**: newer, but its price is not in the built-in table and was not verified; adding it later only needs a table entry and a new recording.
- **A Claude model**: the gateway has no Anthropic provider yet.
- **A scripted fake model**: free and fully deterministic, but it would not show what a real model does with the tools, the policies or the attack.

## Consequences
- (+) CI replays the example on every change without a key, network or cost.
- (+) Recording again needs only `OPENAI_API_KEY` and `--record`.
- (−) When OpenAI retires the snapshot, the example has to move to another model and be recorded again; this ADR is then superseded.
- (risk) Another snapshot may follow the injected instruction differently. This one ignored it in every attacked trial of the recording; the `no-external-email` policy blocks the email for a model that does not.

## Related
- [ADR-023](ADR-023-langgraph-adapter.md) — the LangGraph adapter the example runs on.
