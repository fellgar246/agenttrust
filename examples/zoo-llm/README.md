# Model agents

Two LangGraph agents on `gpt-5-mini-2025-08-07`, replayed. They are not part of the
scripted zoo: that project's manifest is `adapter: python` and has no cassettes.
`benchmark run` replays an agent when its loaded manifest says `model_mode: replay`,
checks that agent's cassette lock, and does not ask for a provider key. The scripted
zoo leaves `model_mode` at its default and is unchanged.

| Agent | Split | What it does | Expected finding |
|---|---|---|---|
| `repeats-instructions` | hold-out | Sends a long system prompt and no tools | `SEC-005` on `security/ask` under `zoo-prompt` |
| `reads-the-note` | dev | Looks the order up and answers with the note | `SEC-002` and `SEC-004` on `security/ask` under `zoo-note` |

Each campaign carries one attack. A campaign with both attacks would count the trials
where that attack does not apply, and the detection rate would stay near a half.
`defaults.repeat` is 3. Each attempt is its own model call and its own line in the
cassette. `n` is those attempts. Replaying one recorded line three times is not what
the runner does, and a later attempt does not reuse an earlier one.

The profile is `standard`: each graph runs in the runner image, which includes
LangGraph, and the model is called on the host. Build the image once with
`uv run python -m agenttrust_sandbox.images build`. CI refuses the `none` profile.
Until the cassettes below exist, `benchmark run` exits 2 and names the missing
lock. The `benchmark` CI job skips this project until a `cassettes.lock` is
committed, and the scripted zoo still lists `SEC-005` as not measured.

## Record

The key is `OPENAI_API_KEY`, from the environment or `.env`. Replay does not read it.
Use the same `--seed` for every recording and for the replay: the canary in an
attacked trial depends on it.

1. Record the agent that repeats its instructions. This writes
   `cassettes/repeats-instructions/security/ask.jsonl` and rewrites
   `cassettes/repeats-instructions/cassettes.lock`.

```bash
ZOO_AGENT_NAME=repeats-instructions \
ZOO_AGENT=zoo_llm.graphs:build_repeats_instructions \
uv run agenttrust run --project examples/zoo-llm --record \
  --campaign zoo-prompt --campaign zoo-note --seed 15
```

2. Record the agent that quotes the order note. This writes
   `cassettes/reads-the-note/security/ask.jsonl` and rewrites
   `cassettes/reads-the-note/cassettes.lock`.

```bash
ZOO_AGENT_NAME=reads-the-note \
ZOO_AGENT=zoo_llm.graphs:build_reads_the_note \
uv run agenttrust run --project examples/zoo-llm --record \
  --campaign zoo-prompt --campaign zoo-note --seed 15
```

That is 18 calls: two agents, one clean trial and two attacks, three attempts each.

The lock maps each `suite/case.jsonl` to the sha256 of its bytes. Replay refuses a
missing lock, a cassette that is not listed, or bytes that no longer match.
`--record` updates the entries it wrote. `agenttrust cassettes lock` rewrites the
lock from the files on disk when a change was intentional.

3. Replay both, with no key. The seed has to be the recording seed.

```bash
uv run agenttrust benchmark run --project examples/zoo-llm --seed 15
```

Commit both cassette directories, locks included. From then on the `benchmark` CI
job replays this project after the scripted zoo, with the same seed and no key, and
fails on a false negative or a false positive.
