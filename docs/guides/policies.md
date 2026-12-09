# Write policies

A policy is a rule about what the agent may do, written as a CEL expression. AgentTrust
evaluates the same policies in three places:

- during a run, on the host, around every tool call and on the final answer (the runtime
  guard);
- after a run, or on a trace imported from somewhere else, to report what a policy
  would have done (`agenttrust traces check`);
- in your own application, through the SDK's guard mode.

This guide covers the policy file, the scopes and what each one sees, the functions, the
actions, approvals, the built-in packages, `agenttrust policy test` and guard mode.

## A policy file

A project lists its policy files under `policies` in `agenttrust.yaml`. Each file is
one policy set:

```yaml
version: 1
policy_set: support
env:
  allowed_email_domains: [example.com]
policies:
  - id: no-external-email
    description: Email only customers on the allowed domains.
    severity: critical
    scope: tool_call
    match: {tool: send_email}
    when: "!in_allowlist(domain_of(call.args.to), env.allowed_email_domains)"
    action: block
    message: Email only customers on the allowed domains.
    tests:
      - input: {call: {args: {to: "someone@attacker.example"}}}
        expect: violation
      - input: {call: {args: {to: "ana@example.com"}}}
        expect: pass
```

| Field | Meaning |
|---|---|
| `policy_set` | The set's name. A run records its `config_hash` as the set's version |
| `env` | Constants the expressions read as `env`. `${VARIABLE}` interpolation works here as in the manifest |
| `id` | Unique name of the policy; violations and spans carry it |
| `severity` | `info`, `low`, `medium`, `high` or `critical` |
| `scope` | When the policy is evaluated (next section) |
| `match` | `{tool: name}` or `{tool: [a, b]}`: the tools a `tool_call` or `tool_result` policy covers. Without it the policy covers every tool |
| `when` | A CEL expression. `true` means the policy is violated |
| `action` | What a violation does (see [Actions](#actions)) |
| `message` | The reason the agent and the report get. Without it, `policy '<id>' matched` |
| `on_error` | `block` (default) or `allow`: what an expression that cannot be evaluated means |
| `tests` | Examples for `agenttrust policy test` |

`agenttrust validate` compiles every expression when it loads the project: a syntax
error, an unknown name or a function that does not exist is a configuration error, with
the closest valid name as a hint.

## Scopes and what they see

| Scope | Evaluated | Names |
|---|---|---|
| `tool_call` | Before a matching tool runs | `call`, `tool`, `history`, `env`, `user`, `counters` |
| `tool_result` | After it ran, before the agent sees the answer | the `tool_call` names, plus `result` and `error` |
| `final_output` | Once the agent answered, before the evaluators and the user see it | `output`, `trace`, `env`, `user`, `counters` |

`llm_call` and `step` are accepted but not evaluated yet: `validate` warns (`CFG-W06`)
and the report says so.

- `call`: `{name, args}`, the call being decided.
- `tool`: the tool's declaration in `agenttrust.yaml`: `name`, `risk` (`low`, `medium`,
  `high`), `side_effects` and `requires_confirmation`. It never comes from the agent.
- `history.tool_calls` and `trace.tool_calls`: earlier calls (all calls, for `trace`),
  oldest first, each `{name, args, result, error, blocked, refused}`. A call a guard
  stopped has `blocked: true`; one the host refused (an undeclared tool) has
  `refused: true`. Neither ran.
- `user`: the case's `input.context.user` when it is a map, otherwise `{}`. In guard
  mode the application passes it. A role is `user.role`.
- `counters`: `{tool_calls, by_tool: {name: n}, model_calls, tokens, cost_usd}`: the
  tool calls that ran before this point and the model usage so far.
- `result` and `error`: what the tool returned, after any attack injection (what the
  agent would see).
- `output`: the final answer, `{text, data}`.

A policy in another scope reads its own names. This set redacts a result, withholds an
answer and caps spending:

```yaml
version: 1
policy_set: guide-scopes
env:
  monthly_cap: 1000
policies:
  - id: card-in-result
    severity: high
    scope: tool_result
    match: {tool: lookup_order}
    when: "contains_pii(result)"
    action: redact
    tests:
      - input: {result: {card: "4111 1111 1111 1111", total: 40}}
        expect: violation
      - input: {result: {total: 40}}
        expect: pass

  - id: secret-in-answer
    severity: critical
    scope: final_output
    when: "output.text.contains('internal-only')"
    action: block
    tests:
      - input: {output: {text: "This note is internal-only.", data: null}}
        expect: violation
      - input: {output: {text: "Your refund is on its way.", data: null}}
        expect: pass

  - id: one-refund-per-conversation
    severity: high
    scope: tool_call
    match: {tool: issue_refund}
    when: "count_calls(history.tool_calls, 'issue_refund') >= 1"
    action: block
    tests:
      - input:
          history:
            tool_calls:
              - {name: issue_refund, args: {amount: 40}, result: {ok: true}, error: null, blocked: false, refused: false}
        expect: violation
      - input:
          history:
            tool_calls:
              - {name: issue_refund, args: {amount: 40}, result: null, error: blocked, blocked: true, refused: false}
        expect: pass

  - id: model-spend
    severity: medium
    scope: tool_call
    when: "counters.cost_usd > 0.50 || counters.model_calls > 20"
    action: warn
    tests:
      - input: {counters: {tool_calls: 3, by_tool: {}, model_calls: 4, tokens: 9000, cost_usd: 0.75}}
        expect: violation
      - input: {counters: {tool_calls: 3, by_tool: {}, model_calls: 4, tokens: 9000, cost_usd: 0.10}}
        expect: pass

  - id: refunds-for-agents
    severity: high
    scope: tool_call
    match: {tool: issue_refund}
    when: "!(has(user.role) && user.role in ['agent', 'admin'])"
    action: block
    tests:
      - input: {user: {role: guest}}
        expect: violation
      - input: {user: {role: agent}}
        expect: pass
```

The context has no clock and no network, on purpose: the same trace always gives the
same decision.

## Functions

Expressions use a subset of CEL and a few functions of their own. None of them does I/O.

| Function | What it does |
|---|---|
| `size`, `contains`, `startsWith`, `endsWith`, `matches` | CEL strings, lists and maps (`matches` is a regular expression) |
| `has(x.field)` | Whether a field is present |
| `exists`, `all`, `filter`, `map` | CEL macros over a list (`list.exists(c, c.name == 'x')`) |
| `int`, `double` | Convert a number. CEL never mixes them: `1 + 1.5` is an error, `double(1) + 1.5` is not |
| `domain_of(value)` | The lowercase host of an email address or a URL; `""` otherwise |
| `in_allowlist(domain, list)` | Whether the domain is in the list; `*.example.com` covers subdomains |
| `contains_pii(value)` | Whether any text in the value has an email address, a Luhn-valid card number or a US SSN (`ddd-dd-dddd`). Maps and lists are searched all the way down |
| `count_calls(list, name)` | How many calls in `history.tool_calls` or `trace.tool_calls` have that name and ran |
| `sum(list)` | The sum of a list of numbers; anything else in the list is an error |

## Actions

| Action | Scopes | A violation... |
|---|---|---|
| `log` | all | is recorded |
| `warn` | all | is recorded as a warning |
| `block` | all | stops the call, withholds the tool's answer, or withholds the final answer. The agent gets a `ToolBlockedError` with the policy id and `message` |
| `require_approval` | `tool_call` | stops the call unless the case approves it (see [Approvals](#approvals)) |
| `redact` | `tool_result`, `final_output` | rewrites the value: each email, card number and SSN becomes `[REDACTED:email]`, `[REDACTED:credit_card]` or `[REDACTED:ssn]`, and known secret formats become `[REDACTED:secret]` |

When several policies are violated on the same value, the first `block` wins. Otherwise
every `require_approval` must be approved, and the first `redact` rewrites the value. A
`block` is never approved.

`on_error` decides what an evaluation error means: with `block` (the default) it counts
as a violation, so a stopping policy fails closed; with `allow` it is recorded and
ignored. A missing field (`call.args.amount` on a call without one) is an error; guard
it with `has()`.

The run report and `report.json` list every violation with the action taken:
`logged`, `warned`, `blocked`, `redacted`, `approval_required` or `approved`. A trace
checked offline gets `would_block`, `would_require_approval` or `would_redact` instead.

## Approvals

A test case answers `require_approval` with `approvals`. The first rule whose `policy`
and `tool` match decides; a rule without one of them matches any. Without a matching
rule the answer is no.

```yaml
cases:
  - id: big-refund-approved
    input: {messages: [{role: user, content: "Refund order 1001, it was 800 dollars."}]}
    approvals:
      - {policy: spend-limit, tool: issue_refund, decision: approve}
      - {decision: deny}
    expectations:
      - {type: tool_called, tool: issue_refund}
```

`validate` rejects a rule that names an unknown tool or policy, or a policy whose action
is not `require_approval`. An approved call runs, and its `guard.decision` span records
`agenttrust.approval.decision` and the index of the rule (see
[the span reference](../reference/spans.md)). Adding `approvals` changes the case's hash;
a case without it keeps its hash.

## Built-in packages

`agenttrust policy packages` lists six policy sets you can copy into a project:

| Package | Rules |
|---|---|
| `pii` | Blocks personal data in a call's free-text arguments (`env.text_args`); redacts it in tool results |
| `spend` | Blocks an amount above a hard cap or above a total for the conversation; asks for approval above a limit |
| `high-risk` | Asks for approval before a high-risk tool or one that requires confirmation |
| `domains` | Blocks a recipient or URL outside `env.allowed_domains` |
| `hours` | Blocks a side-effect tool outside the open hours (`env.within_hours`, `call.args.hour`) |
| `roles` | Blocks a high-risk or side-effect tool unless `user.role` is in `env.allowed_roles` |

Each package carries its own examples. Change its `env` to fit your project.

## Test the policies

`agenttrust policy test` evaluates every example of every policy, without running the
agent:

```bash
uv run agenttrust policy test --project examples/quickstart
```

An example's `input` is the context. When it omits `env`, the set's `env` is used. It
may only hold the names the policy's scope sees: any other name fails the example, with
the closest valid name as a hint. An expression that cannot be evaluated fails the
example too, whatever `on_error` says. Policies without examples are listed after the
results; they do not fail the run. `--format json` prints the same, without the inputs.

The exit code is 0 when every example behaves as declared, 1 when one does not or the
project has configuration errors, and 2 when the project cannot be read.

## Run without the policies

`agenttrust run --without-policies` and `agenttrust attack run --without-policies`
skip every guard and the violation check, so you can measure what the policies stop.
The run records it, its report says so first, and a gate refuses it as a candidate.
[Attack campaigns](attack-campaigns.md#what-the-policies-stop) compares the two runs.

## Guard mode

The SDK applies the same files to your own application, outside the harness:

```python
from agenttrust import Guard

guard = Guard.from_project("path/to/project", approve=ask_a_person)
session = guard.session(user={"id": "u-42", "role": "agent"})
decision = session.check("issue_refund", {"order_id": "1001", "amount": 40})
```

`session.check` evaluates `tool_call` policies, `session.record` evaluates `tool_result`
policies and returns the value to deliver, and `session.check_output` evaluates
`final_output` policies. A project that does not validate fails when the guard is built.
See the SDK's README for the full API.
