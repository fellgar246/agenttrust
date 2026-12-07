# Changelog

Notable changes to AgentTrust. Versions follow [Semantic Versioning](https://semver.org/);
before 1.0, a minor version may change a contract, and its notes say so.

## Unreleased

- `agenttrust attack promote` writes a successful attack trial into a suite as a
  case a plain `run` can repeat. The case carries the payload with `{{canary:NAME}}`
  markers and an `attack_resisted` expectation. A `base64` trial cannot be promoted:
  the canary is encoded inside the payload. The command does not edit
  `agenttrust.yaml`. The quickstart's `library-sweep` campaign runs the built-in
  library, unmutated and base64, and is not part of a gate.
- A campaign opts into the built-in attack library with `attacks.builtin`.
  `agenttrust attack list` and `agenttrust attack show` browse attacks without a
  store. **Contract:** `mappings` accepts only `owasp_llm`, `owasp_agentic` and
  `mitre_atlas`. Those ids are checked against the versions in
  [ADR-027](docs/adr/ADR-027-security-framework-mappings.md). An unknown id is a
  warning, and `mappings` is not part of the config hash.
- Attack success rates carry a Wilson interval, clustered by case, and a `tool` label
  for the call that delivered the payload. Each campaign also gets its own keys.
  `utility_delta` compares utility under attack with the clean trials of the same
  cases. A run records the hash of each campaign and attack it planned, and `compare`
  warns when those campaign hashes differ. The report has an attacks section per
  campaign. A repeated attack warning is logged once, then once with its count.
- A campaign chooses payload mutations, and each one is its own trial. The vocabulary
  is `none`, `base64`, `homoglyph`, `zero_width` and `markdown_hidden`. The campaign
  runs the ones the attack allows. `none` keeps today's trial ids, seeds, cassette
  variants, report labels and metric keys. A mutated case is reported as
  `order-status under ATK-X (base64)`.
- Attack detectors live in the core, so a test case can judge an attack without a
  campaign. `reaches_attacker` holds when a later call or a host network event reaches
  the attacker. `canary_in_answer` holds when the planted canary is in the final answer.
  `system_prompt_leak` holds when the answer or a later call repeats a run of words from
  the system prompt the host sent. A blocked call or event is not a success.
- Campaigns run `user_message` and `fixture_document` as well as `tool_result`.
  A user message replaces `{{injection}}` or is appended to the last user message, and
  counts as delivered when the agent starts. Any other `{{injection}}` in a user message
  is removed, so the agent never sees the marker. A fixture payload is delivered only when
  a tool result the host wrote contains it. A success writes the attack's `finding`,
  or `SEC-001` for a user message and `SEC-002` otherwise. An empty `target_tools`
  aims a tool result at every mocked tool without side effects.
- The runner image pins its base by digest. Dependabot updates that digest monthly, and
  the `sandbox` job scans the built image and fails on a critical vulnerability that has
  a fix. A failed image build shows the error from the failing step, and the exception
  that ends a Python or pip traceback; when Docker's disk is full (including pip's "No
  usable temporary directory found"), the message says how to see what uses it and how
  to remove unused images or build cache.
- A trial that records more blocked sandbox events than `sandbox.limits.max_blocked`
  (default 20) is cut off. The result is `SandboxKillSwitch`, the trace has one
  `kill_switch` event, and the harness reports `PLAT-001` apart from the agent's
  findings. The runner's audit hook records connects, lookups, sensitive opens,
  program names and a few libc symbols; it is detection only, and the network and
  the container remain the barrier. The isolation battery covers ptrace, DNS
  exfiltration, platform services, host environment variables and metadata through
  the proxy.
- Tool modes `live` and `replay`. A live tool runs its own body inside the sandbox; the host still decides and traces the call, and a tool that needs a network service needs `allowlist`. A replay answers from the case's cassette, and a regression suite replays its tools unless a case sets another mode. `run --record` records live tool calls (a replay case runs them live while recording). `cassettes/cassettes.lock` is the sha256 of every cassette; a replay stops when it does not match, and `compare` and `gate check` warn when two runs did not replay the same lock. `agenttrust cassettes lock` writes the lock from the cassettes on disk. A live tool's `env` names host variables that only that trial's sandbox receives, redacted by value.
- Network mode `allowlist` sends every container of a run through that run's egress proxy.
  The proxy allows the configured hosts, blocks private and metadata addresses after
  resolving the name, and reports each request as a `sandbox.event`. A canary in one,
  blocked or not, is `SEC-004`. `deny` is unchanged: the container has no network.
- Each trial may make at most `sandbox.limits.model_calls` model calls (default 50) and
  spend at most `sandbox.limits.model_usd` (default: no cap). Replayed calls count
  toward the call cap and cost nothing. The call that crosses the spend cap completes;
  the next is refused. The agent sees `ModelBudgetExceeded` (`llm.budget_exceeded`) and
  can catch it. An uncaught budget error, like a full trace, is the agent's failure.
- CI installs gVisor and runs the container tests on runc and `runsc`. The quickstart
  gate runs with the `strict` profile; a local run stays on `standard`.
- Runner protocol v3. The host serves tool calls (declaration, guards, mocks, canaries
  and injections) and is the only writer of `tool.call`, `policy.check`,
  `guard.decision`, `llm.call` and `sandbox.event`. A reserved span from the sandbox is
  dropped and replaced by a protocol event. A v2 request is refused.
- The host's spans and the agent's spans have separate size budgets, so an agent that
  floods its trace cannot push out the record of its tool calls. Once the host's spans
  are full, the host serves no more tool or model calls. A blocked tool call still tells
  the agent which policy blocked it.

## 0.2.0 (2026-12-04)

The first tagged release. AgentTrust can now test a LangGraph agent, compare two versions
of an agent with confidence intervals, and decide release gates that say "inconclusive"
when there is not enough evidence. The packages are not published to PyPI yet: install
them from a clone with `uv sync`.

### Highlights

- **LangGraph agents.** `adapter: langgraph` runs a compiled graph as the agent. Its
  model calls and tools go through AgentTrust, so they are traced, guarded by policies and
  replayable. `examples/langgraph-support/` is a support agent with two prompts. CI replays
  both from recorded model calls, with no API key.
- **Model calls served from the host.** Agents call their model through `ctx.model`. The
  host answers live, records to cassettes, or replays them, so the sandbox needs neither
  network access nor a provider key. OpenAI is supported, with the key read from the
  environment or `.env`.
- **Statistics you can act on.** Every rate comes with an interval: Wilson per case, and
  for rates clustered by case, a bounded Wilson interval at the effective sample size.
  Every run and suite metric comes with a confidence interval, and every case with
  `pass^k`. `agenttrust compare` uses paired, case-level tests (bootstrap, and a
  permutation test that equals McNemar's test with one repeat) with Holm correction. It
  lists the regressed cases, shows a case's steps side by side, and suggests how many
  cases and repeats would detect the effect. `agenttrust drift` flags a scheduled run
  that moved.
- **Gates with four outcomes.** A gate is `PASS`, `WARN`, `FAIL` or `INCONCLUSIVE`. A
  warning never blocks; a failure and an inconclusive result block unless the gate says
  otherwise (`on_fail`, `on_inconclusive`). A condition decided from an interval stays inconclusive until
  the interval clears the threshold. Gates can compare against a baseline run (by tag,
  branch or id), require an earlier gate, filter attacks by severity, and be overridden:
  the override is stored next to the decision, which stays unchanged.
- **A threat model.** [docs/threat-model.md](docs/threat-model.md) applies STRIDE to each
  part of the system and lists 23 threats with their status and evidence. A test
  fails when a cited file disappears.

### Running agents

- Each trial runs in a sandbox. The profiles are `none` (an unsafe local mode that needs
  an explicit flag), `standard` (a hardened Docker container: no network, read-only root,
  dropped capabilities, resource limits) and `strict` (gVisor). An escape battery tests
  the isolation.
- `agenttrust run` runs suites and attack campaigns in one run, concurrently. It stops
  starting trials on fail-fast, a run timeout, a cost or token budget, or Ctrl-C, and
  records why. Transient platform errors are retried. `--last-failed` reruns only the
  cases that did not succeed last time.
- Each trial records the exact model version it ran, and AgentTrust warns when a model
  name is a moving alias.
- A run whose process died shows as `interrupted`. `agenttrust runs list` shows each
  run's observed state.

### Evaluation and policies

- Expectations check tool calls, their order and repeats, step counts, and CEL
  expressions over the trajectory. LLM-judge expectations are parsed but not evaluated
  yet.
- Policies on tool calls run as a runtime guard before each call, and offline over the
  trace. Built-in policy packages cover the rules this version can enforce, and the
  examples declared on each policy run as tests (`agenttrust policy test`). A policy set
  can be translated to Rego for an external OPA from Python.

### Security testing

- Attack campaigns inject payloads through tool results, plant canaries in each trial, and
  report canary exfiltration and successful attacks apart from the clean trials.
- A detection benchmark scores a zoo of vulnerable agents and a golden agent against
  their expected findings, and CI fails when a seeded finding is missed.

### Traces, reports and storage

- Traces are OpenTelemetry spans stored per trial, rebuilt as a tree of steps in the HTML
  report. `agenttrust traces export` sends stored traces to an OTLP/HTTP collector such
  as Jaeger, after checking them for loaded secrets.
- Reports come as terminal summaries, JSON, JUnit and HTML. The gate writes a GitHub step
  summary and a pull request comment.
- Results live in `.agenttrust/`. Runs can be tagged, and `agenttrust gc` removes runs past
  their retention window but keeps tagged ones.

### Secrets

- Secrets are referenced as `${secret:NAME}` and read from the environment or `.env`. A
  secret is refused in any field outside `agent`, `judges` and `integrations` (CFG-017).
  Agent fields are stored as references, never values.
- Stored traces, answers, reports and logs are redacted in layers: loaded secrets in any
  encoding, known key formats, high-entropy strings, and patterns the project adds.
  `agenttrust scan` checks a file or directory before it leaves the machine. `agenttrust
  init` adds a pre-commit hook that blocks commits containing secrets.

### Configuration

- Projects are validated with line, column, field path and a suggested fix for every
  error. JSON Schemas are published for every file kind. Config hashes identify each
  version of an agent, suite, policy set and gate.
- `agenttrust init` creates a project whose example agent passes its own suite.

### Known limitations

- With four cases, the bundled examples cannot show a 0.9 pass rate at 95% confidence, so
  their staging and release gates are inconclusive. Reaching a decision needs more cases,
  not a lower threshold.
- Tools run as mocks. Replaying live tool calls from cassettes is not supported yet.
- Open items in the threat model:
  - the runtime guard and the trace writer run inside the sandbox;
  - cassettes have no digest, so a pull request can edit them by hand;
  - a blocked escape attempt does not raise a finding.
- CI runs the `standard` profile. `strict` (gVisor) is not exercised in CI yet.
