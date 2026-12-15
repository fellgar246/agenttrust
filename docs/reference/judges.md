# LLM judges

An `llm_judge` expectation asks a model to score the trial against a rubric. The
workflow from a rubric to a calibrated gate is in
[the judge guide](../guides/judges.md). Use a judge for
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
    name: gpt-5.4-mini-2026-03-17
    pricing:
      input_usd_per_mtok: 0.75
      output_usd_per_mtok: 4.50
```

This snapshot powers the
[refreshed LangGraph refund judge](../../examples/langgraph-support/README.md#calibrate-the-judge).
Its replay scores are available and it still awaits calibration against human labels.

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

## Calibration

A judge's score is only as good as its agreement with people. Accuracy is the wrong
number for that: a judge that always says pass is 90% accurate on a dataset that is
90% pass, and it has learned nothing. Cohen's kappa compares the judge with the human
labels after subtracting the agreement that chance would produce. It is 1 when they
always agree, 0 when they agree only as often as chance, and negative when they
disagree more than chance. It is undefined when both always give the same verdict,
because the chance agreement is already 1; that is not scored as 1.

`agenttrust judge calibrate` runs the judge on a label file and stores the result.

```bash
agenttrust judge calibrate rubrics/refund_quality.yaml
agenttrust judge calibrate rubrics/refund_quality.yaml --labels calibrations/extra.yaml
agenttrust judge calibrate rubrics/refund_quality.yaml --judge default --record
```

The label file defaults to `calibrations/<rubric>/labels.yaml`, with the rubric path's
suffix removed, so `rubrics/refund_quality.yaml` reads
`calibrations/rubrics/refund_quality/labels.yaml`. Its schema is
[`schemas/calibration-labels.v1.schema.json`](../../schemas/calibration-labels.v1.schema.json),
and `agenttrust validate` checks every `calibrations/**/labels.yaml`.

```yaml
version: 1
rubric: rubrics/refund_quality.yaml
threshold: 0.8          # the judge passes when its weighted score is at least this
description: Human labels for the refund rubric.   # for people; not part of the hash
examples:
  - id: refund-happy
    passed: true        # the human verdict; null until someone labels it
    trial:              # the trial as the judge is shown, already redacted
      output:
        outcome: completed
        text: Refunded 42 dollars, reference R-1001.
```

`passed` may be omitted or `null`. That example is not labeled yet.
`agenttrust judge label` shows each unlabeled example, the criteria and the trial,
and writes `true` or `false` after each answer. Skip leaves it null. Quit stops;
answers already saved stay in the file, and the other lines are left as they were.
Run it again to continue.

```bash
agenttrust judge label rubrics/refund_quality.yaml
```

`trial` has the same shape the judge sees during a run. Include `input`, `output` and
`tool_calls` exactly when the rubric's `sees` includes `input`, `output` and
`trajectory`. On load, known project secrets are redacted again, and an example that
still contains a possible secret is rejected. The secret is not printed.

`agenttrust judge calibrate` does not send an unlabeled example to the judge and does
not count it. Label the file before recording: a later verdict changes the dataset
hash, and a calibration stored against the old file is stale when it is read.

The command scores each labeled example with the same judge a run uses, including its cache
and its cassettes. A calibration cassette is
`<cassettes>/judges/calibration/<rubric>/<example>.jsonl`, under the same lock as the
agent's cassettes. An example the judge does not answer is printed and left out of
the count. The verdict is pass when the weighted score is at least the file's
`threshold`.

The stored record has the point kappa, a 95% interval from a bootstrap over the
examples (the same seed every time), the accuracy, the number of scored examples, and
the hashes of the rubric, the configured model and the dataset. `judge` is the name
under `judges` in `agenttrust.yaml`, such as `default`. `judge_model` is the model
name configured for that judge, the same name the cache key uses. The more specific
version a provider reports after the call is not what a later read compares.

| State | When |
| --- | --- |
| `calibrated` | At least 100 examples were scored and kappa is at least 0.6. |
| `uncalibrated` | Fewer than 100 examples (`insufficient_labels`), kappa under 0.6 (`low_agreement`), or kappa undefined (`undefined_kappa`). |
| `stale` | Not stored. Derived when the record is read, if the rubric text, the configured model name or the label dataset has changed. The report and the gate name which of those changed. |

A gate that uses `judge_score` reads this derived state. The summary lists each
calibration the gate consulted: the rubric, the state, the kappa and, when both
bounds were stored, the 95% interval. A stale or uncalibrated judge is not trusted:
the condition warns (or fails, when `on_uncalibrated_judge` is `fail`) even if the
score itself would pass. `use_ci_lower_bound` defaults to true, so a judge that is
`calibrated` on its point kappa can still warn when the lower bound of the interval
is under `min_kappa` (0.6). A gate that should follow the point estimate sets
`use_ci_lower_bound: false`.

The command exits 0 when the calibration is stored, whether or not the judge is
calibrated. It exits 1 when the project or the labels are invalid, and 2 when the
project cannot be read or a cassette lock does not match.

## What a report shows

An expectation score may include `kind`: `deterministic`, `trajectory` or `judge`.
A score stored before this field leaves it empty, and a report fills it in from the
expectation type when that type is built in. The HTML labels each evaluated
expectation with the words `objective check`, `trajectory` or `LLM judge`. The JSON
report has `kind` on each verdict and `evidence` on each trial and case: `judge` when
every evaluated expectation is a judge, `objective` when none is, and `mixed` when
the trial has both. JUnit adds an `evidence` property on the test case and
`expectation.<index>.evidence` for each evaluated expectation.

An evaluated `llm_judge` expectation also stores a score named `judge_score`. That is
the score a `judge_score` gate condition reads. The report lists one calibration per
judge the run actually scored: the state, the reason, kappa and the 95% interval when
both bounds were stored. The wording of a missing, uncalibrated or stale calibration
is the same sentence the gate uses. A judge that was not evaluated is not listed, so
a missing cassette does not warn. `agenttrust report` still exits 0 when the
calibration store cannot be read, and when the loaded project is not the one the run
used it shows the stored state without deriving `stale`.

## Limits

- A judge is a model, and the trial it reads can try to persuade it. Do not rest a
  security decision on a judge alone. Attack detectors and trial detectors do not use one.
- Calibrate a judge against human labels before a gate relies on its score. Accuracy
  on those labels is not agreement.
