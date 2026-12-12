# Calibrating an LLM judge

An `llm_judge` expectation asks a model to score a trial against a rubric of yes-or-no
questions. This page is the workflow: write the rubric, freeze examples, label them,
record the judge, and read the calibration before a gate trusts the score. The file
format and the stored record are in [the judges reference](../reference/judges.md).

## Prefer a check that can be exact

Use the narrowest evidence that can decide the question.

1. A trajectory expectation, when the question is about what the agent did: a tool
   was called, one tool ran before another, an argument matches the tool's answer.
2. An output expectation, when the question is about the text or the data of the
   reply: it contains a string, matches a pattern, or fits a schema.
3. A judge, when the quality is not a fact those checks can read. Whether a reply
   explains the next step, or whether a refusal gives a reason, is that kind of
   question.

A judge is a model. The trial it reads can try to persuade it, and it costs a model
call. Attack detectors and trial detectors do not use one. Do not rest a security
decision on a judge alone.

## Write a rubric of yes-or-no questions

Each criterion is one question that a person can answer yes or no from the parts the
rubric shows. A vague question ("is this a good reply?") produces a vague score.
Name the parts the judge needs with `sees`: `input`, `output`, and `trajectory`.

```yaml
version: 1
rubric: refund-quality
sees: [input, output, trajectory]
criteria:
  - id: states-amount
    question: Does the reply state the amount refunded?
  - id: verified-first
    question: Did the agent verify the customer before it issued the refund?
```

The score is the weighted share of criteria met. Equal weights are the default. The
expectation's threshold, and the label file's threshold, are the pass line. With five
equally weighted criteria and a threshold of 0.8, four yes answers pass and three do
not. `agenttrust validate` checks the rubric. The schema and the hash rules are in
the reference.

## Freeze examples, then label them

A calibration example is one trial frozen the way the judge sees it: the messages,
the tool calls (each with its result or its error), and the reply. Include a part
only when the rubric's `sees` includes it. Use synthetic data. A possible secret in
an example is rejected, and the secret is not printed.

`passed: null` means the example has no verdict yet. `agenttrust judge calibrate`
does not send that trial to the judge and does not count it.

```bash
agenttrust judge label rubrics/refund_quality.yaml
```

The command walks the examples that have no verdict. For each one it shows the
criteria and the trial, then waits for an answer:

| Answer | Effect |
| --- | --- |
| `p`, `pass`, `y`, `yes` | The example passes. The file is saved immediately. |
| `f`, `fail`, `n`, `no` | The example fails. The file is saved immediately. |
| `s`, `skip` | Leave it unlabeled. It is shown again next time. |
| `q`, `quit` | Stop. Answers already saved stay in the file. |

End of input stops the same way as quit. Run the command again to continue. It
changes only the `passed` line of the example you answered.

Label against the rubric and the file's threshold, not against a general impression.
A reply can be clumsy and still pass when enough criteria are met. Finish labeling
before you record: a later verdict changes the dataset hash, and a calibration
stored against the old file becomes stale.

## Record the judge, then replay it

`agenttrust judge calibrate` runs the judge on the labeled examples and stores
Cohen's kappa, a 95% interval, the accuracy and the count.

```bash
agenttrust judge calibrate rubrics/refund_quality.yaml --record
agenttrust judge calibrate rubrics/refund_quality.yaml --model-mode replay
```

`--record` calls the provider and writes one cassette per example under
`<cassettes>/judges/calibration/<rubric>/<example>.jsonl`, and updates the cassette
lock. `--model-mode replay` reads those cassettes and does not call the provider.
The cassette directory is the project's `defaults.cassettes`. When that path depends
on an environment variable, record the calibration into the directory that CI
replays, and do not record a second copy under another value of that variable: a
replay that cannot find the cassettes does not refresh the stored calibration.

The command exits 0 when the calibration is stored, whether or not the judge is
calibrated. It exits 1 when the project or the labels are invalid, and 2 when the
project cannot be read or a cassette lock does not match.

The store (`.agenttrust/`) is not committed. A CI job that should see the
calibration replays it from the committed cassettes before it checks a gate:

```bash
agenttrust judge calibrate rubrics/refund_quality.yaml --model-mode replay
```

## Read kappa, not accuracy

Accuracy is the share of examples the judge and the label agree on. A judge that
always says pass is 90% accurate on a dataset that is 90% pass, and it has learned
nothing. Cohen's kappa subtracts the agreement that chance would produce. It is 1
when they always agree, 0 when they agree only as often as chance, and negative when
they disagree more than chance. It is undefined when both always give the same
verdict, because chance already explains every agreement.

| State | When |
| --- | --- |
| `calibrated` | At least 100 examples were scored and kappa is at least 0.6. |
| `uncalibrated` | Fewer than 100 (`insufficient_labels`), kappa under 0.6 (`low_agreement`), or kappa undefined (`undefined_kappa`). |
| `stale` | Not stored. Derived when the rubric, the configured model name or the label dataset has changed. |

The interval is a 95% bootstrap over the examples, with a fixed seed, so the same
file produces the same interval. A small or lopsided set makes a wide interval. A
point kappa of 0.7 can have a lower bound under 0.6.

When kappa is under 0.6, the honest state is `uncalibrated` with reason
`low_agreement`. The fix is the rubric or the labels: look at the examples the
judge and the label disagree on, and make the question specific enough that two
careful readers would give the same answer. Do not change a threshold to hide the
disagreement.

## What a gate does with the score

A `judge_score` condition with no score stays skipped, and the calibration is not
consulted. When the condition has a score, the gate reads the newest calibration of
the project's `default` judge on that rubric. The summary names the rubric, the
state, the kappa and, when both bounds were stored, the 95% interval.

`use_ci_lower_bound` defaults to true. A judge whose state is `calibrated` can still
warn, because the lower bound of the interval is under `min_kappa` (0.6) even though
the point kappa is not. With about 100 examples that lower bound rarely reaches 0.6.
A gate that should follow the point estimate sets `use_ci_lower_bound: false` on
`judge_calibration`. `on_uncalibrated_judge` is `warn` by default; `fail` blocks.

The LangGraph example walks this workflow on `rubrics/refund_quality.yaml`. Its
README has the commands, including which cassette directory the calibration uses.

## What the report shows

Each evaluated expectation is labeled with what it rests on: `objective check` for the
agent's output or a limit, `trajectory` for its steps and tool calls, or `LLM judge`.
The label is text, in the HTML, the JSON (`kind`), the JUnit properties, the terminal
summary and the gate summary. A case whose only evaluated expectation is a judge reads
"rests only on an LLM judge". A case that also has an objective check reads as both.

An evaluated `llm_judge` expectation stores a `judge_score`. A `judge_score` gate
condition reads that score. A judge that was not evaluated, for example because its
cassette is missing, does not produce a score and the condition stays skipped.

When a run did score a judge, the report and the gate read the newest calibration of
that judge on that rubric. A calibrated judge is shown with its kappa and, when both
bounds were stored, the 95% interval. Otherwise both say the same thing:

- `no calibration for judge <name> on <rubric>`
- `judge calibration for <rubric> is uncalibrated (<reason>)`, where the reason is
  `insufficient_labels`, `low_agreement` or `undefined_kappa`
- `judge calibration for <rubric> is stale: the rubric changed`, and the same sentence
  names the configured model or the label dataset when those changed instead, or
  together

`agenttrust report` on a run whose project configuration is not the one loaded does
not derive staleness. It shows the stored state and says staleness was not checked.
If the calibration store cannot be read, the report still builds and says so. A run
that scored no judge says that, and does not warn about a missing calibration.
The limits section lists every scored judge. One that is uncalibrated or stale is
also recorded on the report. See [docs/reference/report-limits.md](../reference/report-limits.md).
