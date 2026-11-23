# Quickstart

A small, complete AgentTrust project for a customer support agent that looks up orders
and issues refunds. All data is synthetic and uses `example.com` addresses.

```
agenttrust.yaml           the agent under test, its tools, the sandbox and the files below
suites/functional.yaml    test cases with mocked tools and expectations
policies/default.yaml     runtime policies (refunds need a verified identity, no external email)
gates/staging.yaml        conditions a run must meet before release
fixtures/orders.json      data referenced by a test case
rubrics/refund_quality.md rubric for the LLM judge
.env.example              variables used by agenttrust.yaml (all have defaults)
```

## Validate it

From the repository root:

```bash
uv run agenttrust validate --project examples/quickstart
```

```
0 errors, 0 warnings in 4 files
```

Introduce a typo, for example rename `agent:` to `agnet:` in `agenttrust.yaml`, and run it
again: each error points to the file, line and column, and suggests a fix. The command
exits with code 1.

```
examples/quickstart/agenttrust.yaml:3:1: error[CFG-004] missing required field 'agent' at top level
  hint: add 'agent: …'
examples/quickstart/agenttrust.yaml:5:1: error[CFG-003] unknown field 'agnet' at top level
  hint: did you mean 'agent'?

2 errors, 0 warnings in 4 files
```

Use `--format json` for a machine-readable report (its JSON Schema is
`schemas/domain/validate-report.v1.schema.json`).

## Variables

`agenttrust.yaml` uses `${AGENT_MODEL:-…}`, `${JUDGE_MODEL:-…}` and `${BUDGET_USD:-…}`. To
override the defaults, copy `.env.example` to `.env` and edit it, or export the variables
in the shell. A variable is looked up in the environment first, then in `.env`, then in
its default; `.env` is never exported to other processes. An unset variable without a
default is a warning locally and an error when `CI=true` (or with `--strict-env`).

Keep API keys out of `agenttrust.yaml`: reference them as `${secret:OPENAI_API_KEY}` and
put the value in `.env` or the environment. Secret values are never written to the
result store or shown in messages, and `validate` warns (`CFG-W04`) when a value in
`agenttrust.yaml` looks like a real key.
