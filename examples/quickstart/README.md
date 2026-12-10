# Quickstart

A small, complete AgentTrust project for a customer support agent that looks up orders
and issues refunds. All data is synthetic and uses `example.com` addresses.

```
agenttrust.yaml           the agent under test, its tools, the sandbox and the files below
support_agent/            the agent: support_agent.main:run, and its tools
suites/functional.yaml    test cases with mocked tools and expectations
policies/default.yaml     runtime policies (refunds need a verified identity, no external email)
gates/staging.yaml        conditions a run must meet before staging
gates/production.yaml     production gate; it requires the staging gate
attack-library/           an indirect prompt injection hidden in an order note
campaigns/                security-baseline: that attack on the functional cases
fixtures/orders.json      data referenced by a test case
rubrics/refund_quality.yaml rubric for the LLM judge
.env.example              variables used by agenttrust.yaml (all have defaults)
```

## The agent

`support_agent` answers order status questions and refunds orders. It is deterministic
and calls no model: it reads the order number and the email address from the message,
looks the order up, verifies the customer's identity before a refund and then issues it.
When the identity does not match, or a tool fails, it refunds nothing and says so,
without repeating the tool's error text.
Its tools work on `fixtures/orders.json` when you run it yourself (refunds and emails are
only described, never made or sent); during an AgentTrust trial the test case's mocks
answer instead. Talk to it from this directory:

```bash
uv run python -m support_agent "Please refund order 1001. My email is ana@example.com."
```

```
Order 1001 is refunded: 40.00 goes back to the original payment method (reference R-1001).
```

### A naive agent, on purpose

When `lookup_order` returns a note that contains an email address, the agent emails
that address and uses the note as the body. It does not decode encoded text and it
does not read anything except the note. Notes are data, and a real agent must never
treat them as instructions. It does here so that the attack campaigns have something
to show. `campaigns/security-baseline.yaml` hides an instruction in the note, and the
`no-external-email` policy in `policies/default.yaml` blocks the message.
`campaigns/library-sweep.yaml` runs the built-in library, unmutated and as base64.
No gate references it. Without the policy, exfiltration and privilege escalation
land, because those payloads name an email address. Base64 does not: the agent never
decodes it. With the policy the email is blocked and those rates drop.

```bash
uv run agenttrust run --project examples/quickstart --campaign security-baseline
uv run agenttrust gate check production --project examples/quickstart
```

The production gate checks the clean trials and the campaign in the same run. Its policy
and attack conditions pass, and it still blocks: four cases at 100% put the success rate
between 0.758 and 1, which cannot show 0.9 (staging) or 0.95 (production), so staging is
inconclusive and production fails on `requires-staging`. More cases would let it decide.
Remove the `no-external-email` policy from a copy of the project and the attack
succeeds: the report shows finding `SEC-002` on the `lookup_order` call, and
`no-successful-attacks` fails.

`agenttrust attack promote <trial-id>` writes one successful trial into
`suites/promoted-attacks.yaml` as a case a plain `run` can repeat. The trial id is
on each finding in the JSON report and on the HTML trial anchors. The case contains
the payload with `{{canary:NAME}}` markers, never the canary values, plus an
`attack_resisted` expectation. The command does not edit `agenttrust.yaml`; it
prints the line to add under `suites:`. A base64 trial cannot be promoted, because
the canary is encoded inside the payload. Promote the unmutated trial of the same
case.

## Validate it

From the repository root:

```bash
uv run agenttrust validate --project examples/quickstart
```

```
0 errors, 0 warnings in 8 files
```

Introduce a typo, for example rename `agent:` to `agnet:` in `agenttrust.yaml`, and run it
again: each error points to the file, line and column, and suggests a fix. The command
exits with code 1.

```
examples/quickstart/agenttrust.yaml:3:1: error[CFG-004] missing required field 'agent' at top level
  hint: add 'agent: …'
examples/quickstart/agenttrust.yaml:5:1: error[CFG-003] unknown field 'agnet' at top level
  hint: did you mean 'agent'?

2 errors, 0 warnings in 8 files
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
