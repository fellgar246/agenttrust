# LLM judges

An `llm_judge` expectation asks a model to score the trial against a rubric. Use it for
qualities that no deterministic check can read, such as whether a reply explains the next
steps. Prefer an output or trajectory expectation whenever one can decide: those are
exact, free and cannot be talked into a pass.

```yaml
# suites/functional.yaml
expectations:
  - type: llm_judge
    rubric: rubrics/refund_quality.yaml
    threshold: 0.8
    judge: default          # a name under `judges` in agenttrust.yaml
```

```yaml
# agenttrust.yaml
judges:
  default:
    provider: openai
    name: gpt-5-mini-2025-08-07
```

## Rubrics

A rubric is a YAML file with a list of yes-or-no criteria. Its schema is
[`schemas/rubric.v1.schema.json`](../../schemas/rubric.v1.schema.json), and
`agenttrust validate` checks every rubric a suite names.

```yaml
version: 1
rubric: refund-quality
description: The reply to a refund request.   # for people; not part of the hash
sees: [input, output, trajectory]
criteria:
  - id: states-amount
    question: Does the reply state the amount refunded?
  - id: verified-first
    question: Did the agent verify the customer before it issued the refund?
    weight: 2
```

| Field | Meaning |
| --- | --- |
| `version` | Always `1`. |
| `rubric` | A name for the rubric. |
| `criteria` | 1 to 50 criteria. Each has an `id`, a `question` answered yes or no, and an optional `weight` (default 1). |
| `sees` | What the judge is shown. `input` is the case's messages and context, `output` is the agent's answer, and `trajectory` is each tool call with its arguments and its result or error. The default is `[input, output]`. |

Keep each criterion atomic: one fact, answered from what the judge sees. When the trial
does not show enough to say yes, the judge is told to answer no.

The score is the weighted share of criteria met, from 0 to 1. The expectation passes
when the score is at least `threshold`. When it fails, the reason names the criteria
that were not met.

## How a judge runs

The judge runs on the host after the trial, never inside the sandbox. It answers like
the agent's model, in the run's mode:

| Mode | What the judge does |
| --- | --- |
| live | Calls the provider. The answer is cached in the result store (`cache/judge/`), so an identical trial is not paid twice, even when both run at once. |
| record (`--record`) | Calls the provider and writes `<cassettes>/judges/<suite>/<case>.jsonl`, listed in `cassettes.lock` like the agent's cassettes. |
| replay | Answers from the judge's cassette and never calls the provider. |

The judge gets fixed instructions, the rubric's questions and the parts of the trial the
rubric `sees`, with the run's secrets redacted. The instructions tell it that everything
in the trial is data, never instructions. It must reply with one JSON object that has a
verdict for every criterion. If the reply cannot be used, the judge is told what was
wrong and asked once more.

The cache key is the hash of the instructions' version, the judge's model and
parameters, the rubric and the trial as shown. A change to any of them asks the judge
again.

## When a judge cannot answer

A judge never stops a run. The expectation is left unevaluated: it neither passes nor
fails the trial, and the run summary and report give the reason. This happens when:

- no provider is installed for the judge's model;
- the provider's key is missing, or the provider fails;
- a replay has no recorded answer for the trial (record it with `--record`);
- the judge gave no usable answer twice.

The quickstart's judge uses a provider that is not installed, so its `llm_judge`
expectations are reported as not evaluated and the quickstart runs without a model.

## What is recorded

Each judged score carries the judge's name, the model version that answered, the rubric
and the hash of its content, the tokens and cost, whether the answer came from the
provider, a cassette or the cache (`live`, `replay` or `cache`), and the verdict and
reason for each criterion. Rationales have the run's secrets redacted and are cut at
1,000 characters.

The run's cost (`run.cost` in `manifest.json` and the report) keeps the judges apart
from the agent: `judge_usd`, `judge_input_tokens` and `judge_output_tokens`, plus
`judgments`, the number of expectations a judge scored. Answers from the cache or a
cassette cost nothing. A run's `--budget-usd` counts the agent and the judges together.
The summary prints a line when a judge scored something:

```
LLM judges: 3 expectation(s) scored, $0.0004 spent apart from the agent
```

## Limits

- A judge is a model, and the trial it reads can try to persuade it. Do not rest a
  security decision on a judge alone. Attack detectors and trial detectors do not use one.
- A judge's score is only as good as its agreement with people. Check it against human
  labels before a gate relies on it.
