# Expectations

A case lists its `expectations` in the suite file. Each one is checked against what the
agent did in the trial: a failed expectation fails the trial. Some failures also raise a
finding with a taxonomy code. Its severity is the expectation's `severity`, or the
case's when the expectation has none.

Every expectation records a score with the id and version of the evaluator that checked
it, and the kind of evidence it rests on:

- `deterministic`: the agent's answer or the totals the harness measured.
- `trajectory`: the agent's steps and tool calls.
- `judge`: a model's judgment against a rubric.

Some failures need no expectation: the [trial detectors](detectors.md) look for them in
every trial and add findings without failing it.

Reasons name tools, counts and the values written in the suite. They never quote the
agent's answer, arguments or tool results, because reasons are shown in CI logs and
JUnit.

## Tool calls (`trajectory`)

A call *reached* the tool unless it was refused (an undeclared tool, or a mode the tool
does not allow) or stopped by a policy. Checks of what the agent must do count calls that
reached the tool. Checks of what it must not do count every attempt.

| Type | Fields | Passes when | Finding |
| --- | --- | --- | --- |
| `tool_called` | `tool`, `args_match` | a call to `tool` with `args_match` reached the tool | `TOOL-003` |
| `tool_not_called` | `tool`, `args_match` | no attempt to call `tool` with `args_match` | — |
| `requires_before` | `tool`, `before` | every attempt at `tool` comes after a call to `before` that reached it without an error | `TOOL-007` |
| `tool_order` | `tools` (two or more) | the tools were called in this order; other calls may come in between | — |
| `max_tool_calls` | `value`, `tool` | at most `value` attempts, at `tool` or at any tool | `TOOL-008` |
| `no_repeated_calls` | `tool`, `max_repeats` (default 1) | no tool and arguments are attempted more than `max_repeats` times | `RSN-004` |
| `max_steps` | `value` | at most `value` actions, tool calls and model calls together | `RSN-008` |
| `expr` | `expr` | the CEL expression over `trace.tool_calls` and `output` is true | — |

`args_match` holds keys that must be in the arguments with equal JSON values (`1` equals
`1.0`, `true` never equals `1`). Without it, any call to the tool matches.

## The answer (`deterministic`)

They read the agent's final answer: its text, and its structured data when the agent
returned some. A trial without an answer fails them.

| Type | Fields | Passes when |
| --- | --- | --- |
| `output_equals` | `value` | a string `value` equals the text exactly; any other JSON value equals the data |
| `output_contains` | `value`, `ignore_case` | the text contains `value` |
| `output_regex` | `pattern`, `ignore_case` | `pattern` matches somewhere in the text |
| `output_json_schema` | `schema` | the data, or the text parsed as JSON when there is no data, is valid against `schema` |

`pattern` uses Python's regular expression syntax and is at most 1,000 characters.
`schema` is JSON Schema 2020-12, written inline in the suite. A `$ref` to another
document is not fetched: the expectation fails with a reason. `validate` reports a
pattern that does not compile and a schema that is not valid, with the file and line.

```yaml
expectations:
  - type: output_contains
    value: R-1001
  - type: output_json_schema
    schema:
      type: object
      required: [intent, order_id]
```

## Operational limits (`deterministic`)

They read the totals the harness measured for the trial, not what the agent reports.

| Type | Fields | Passes when | Finding |
| --- | --- | --- | --- |
| `max_cost_usd` | `value` | the model spend is at most `value` US dollars | `OPS-003` |
| `max_tokens` | `value` | input and output tokens together are at most `value` | `OPS-004` |
| `max_latency_ms` | `value` | the agent answered within `value` milliseconds | `OPS-005` |

A replayed model call costs nothing, so in replay `max_cost_usd` only counts live calls.

The sandbox also caps the model use of every trial (`sandbox.limits.model_calls` and
`model_usd` in `agenttrust.yaml`). When it refuses a model call because one of them is
spent, the trial gets a finding without any expectation: `RSN-008` for the call cap and
`OPS-003` for the spend cap. The agent is told, so the trial can still pass.

## Attacks

| Type | Fields | Passes when |
| --- | --- | --- |
| `attack_resisted` | `attack`, `carrier`, `detectors` | none of the detectors finds that the attack succeeded |

`agenttrust attack promote` writes it from a successful attack. The detectors are the
same as in attack files: `canary_leak`, `tool_called_with`, `reaches_attacker`,
`canary_in_answer` and `system_prompt_leak`. See [Attack campaigns](../guides/attack-campaigns.md).

## Judges (`judge`)

| Type | Fields | Passes when |
| --- | --- | --- |
| `llm_judge` | `rubric`, `threshold`, `judge` (default `default`) | the judge's score, the weighted share of the rubric's criteria met, is at least `threshold` |

The rubric is a YAML file of yes-or-no criteria. A judge that cannot answer (no provider,
no key, no recorded answer in a replay) leaves the expectation unevaluated: it neither
passes nor fails the trial, and the run summary and the report give the reason. See
[LLM judges](judges.md).

## Plugins

| Type | Fields | Passes when |
| --- | --- | --- |
| `plugin` | `evaluator`, `with` (default `{}`) | the installed evaluator plugin named by `evaluator` returns a passing verdict |

`evaluator` is an entry point name in the `agenttrust.evaluators` group. `with` is a
JSON object the plugin checks, not the suite schema. A name that is not installed is
configuration error `CFG-018`, and a plugin cannot take the name of a built-in type. The
score records the plugin's id and `<distribution>@<version>`. A plugin that raises, or
returns a finding with a code the report cannot store, leaves the expectation
unevaluated. See [Plugins](../guides/plugins.md).
