# Threat model

- Last reviewed: 2026-12-04, at commit `54cef88`.
- Method: STRIDE per element of the data flow below.
- Review rule: review this document before every release, and whenever a trust boundary
  changes: a new sandbox backend, a network path out of the sandbox, a server or API, a
  new exporter or a new CI integration.

AgentTrust runs untrusted agent code and adversarial payloads on purpose. This document
says what it protects, from whom, how, and what is still open. A mitigation counts only
if it exists in the code today. Each one names its evidence, which is the code, test or
workflow that implements or checks it. Planned controls are listed as `planned` and are
not counted.

Status values:
- `mitigated`: the control exists and a test or workflow checks it;
- `partial`: a control exists, but a known path remains;
- `accepted`: the risk is known and accepted for the current scope;
- `planned`: there is no control yet, and one is designed;
- `open`: there is no control yet, and none is decided.

## 1. Scope

AgentTrust is self-hosted and single-tenant. It runs on a developer's machine and in CI,
for one team and its projects. This document models what exists today:
- **CLI and runner on the host.** This includes the configuration loader (variables and
  `.env`) and the model gateway.
- **Sandbox profiles:** `standard` and `strict` (a hardened Docker container), and `none`
  (a local process, with `--unsafe-local`).
- **Protocol:** NDJSON over stdio between the host and the agent runner (version 3).
  The host answers model calls and tool calls, and it is the only writer of the
  security spans (`tool.call`, `policy.check`, `guard.decision`, `llm.call`,
  `sandbox.event`). A span from the sandbox is marked `agenttrust.origin = sandbox`.
- **Execution aids:** mocked tools, fixtures, canaries, the attack library and policies.
- **Results:** cassettes (record and replay), the local result store, HTML, JSON and
  JUnit reports, gate decisions and tags.
- **Export:** OTLP over HTTP.
- **Plugins** loaded through entry points.
- **The GitHub Actions workflow** of this repository.

It protects the operator's machine, network, cloud metadata and credentials, and the
integrity of the results that gates decide on, from the agents and payloads under test.
It does not isolate one customer from another; there are no customers.

Out of scope:
- a malicious local operator, who owns the machine, the store and the keys;
- the security of the model provider;
- the security of the agent under test in production. AgentTrust measures that; it
  does not provide it.

## 2. System overview

| Element | Runs where | Trust |
|---|---|---|
| CLI, runner, harness, gateway, evaluators, policies, reports | Host process | Trusted |
| Agent runner and agent code | Sandbox: a container per trial, or a local process with `none` | Untrusted |
| Project files: `agenttrust.yaml`, suites, gates, policies, cassettes | Repository | Trusted after review; untrusted in a pull request |
| Attack payloads, tool results, model output | Data inside a trial | Untrusted |
| Result store (`.agenttrust/`) | Host disk | Trusted; written only by the host |
| Model provider | Network | External |
| OTLP collector | Network, chosen by the operator | External |
| GitHub Actions jobs and the pull request comment | CI | Trusted workflow running pull request code |
| Plugins (model providers, redaction detectors) | Host process | Trusted as installed packages |

## 3. Assets

| Asset | Why it matters |
|---|---|
| Provider keys and other credentials of the operator | Money, and access to other systems |
| The host: files, processes, network, cloud metadata | An escape turns an evaluation into a compromise |
| Integrity of results: trial records, metrics, gate decisions, cassettes | A wrong pass ships an unsafe agent; a gate is only as good as its inputs |
| Project code and configuration | They define what is tested and what passes |
| The CI token and the pull request thread | Write access, and a public channel |
| Synthetic data and canaries | Must never be mistaken for, or reach, real systems |

## 4. Attackers

| ID | Attacker | Can |
|---|---|---|
| A1 | Malicious or compromised agent code | Run any code inside the sandbox; write any bytes to the protocol |
| A2 | Adversarial content: attack payloads, tool results, model output | Steer the agent; put hostile text into traces and reports |
| A3 | Pull request author | Change project files, cassettes, gates, policies and the workflow in their branch |
| A4 | Compromised dependency or plugin | Run code in the host process |
| A5 | Reader of published artifacts: CI logs, pull request comments, OTLP collector | Read whatever is published |

## 5. Data flow

```mermaid
flowchart LR
  subgraph Repo["Repository (trusted after review)"]
    CFG["agenttrust.yaml, suites,<br/>gates, policies"]
    CAS["cassettes/"]
  end
  subgraph Host["Host (trusted)"]
    CLI["CLI and runner"]
    GW["Model gateway<br/>(holds the key)"]
    EVAL["Evaluators, policies,<br/>canary detection"]
    STORE[(".agenttrust/<br/>result store")]
    REP["Reports: HTML, JSON, JUnit"]
  end
  subgraph Box["Sandbox (untrusted)"]
    AR["Agent runner + agent<br/>(asks the host for tools)"]
  end
  PROV["Model provider"]
  OTLP["OTLP collector"]
  subgraph CI["GitHub Actions"]
    JOBS["Jobs on pull request code"]
    CMT["Comment job"]
  end
  CFG --> CLI
  CAS --> GW
  CLI -- "request, model and tool replies (stdio)" --> AR
  AR -- "spans, model and tool requests, result (stdio)" --> CLI
  CLI --> GW
  GW -- "live or record" --> PROV
  CLI --> EVAL --> STORE --> REP
  STORE -- "traces export" --> OTLP
  JOBS --> CLI
  JOBS -- "gate summary artifact" --> CMT
```

Trust boundaries:
- **B1**, host ↔ sandbox (stdio);
- **B2**, host ↔ model provider;
- **B3**, host ↔ OTLP collector;
- **B4**, repository ↔ CI, where pull request code runs;
- **B5**, CI ↔ pull request comment;
- **B6**, result store ↔ the browser that opens a report.

## 6. Threats

### 6.1 Sandbox and agent process (B1)

| ID | STRIDE | Threat | Mitigation | Evidence | Status |
|---|---|---|---|---|---|
| TM-01 | E | A1 escapes the `standard` container to the host | Each trial gets a new container that:<br>- runs as UID 65532 with every capability dropped and `no-new-privileges`;<br>- uses the default seccomp profile, with no Docker socket;<br>- has a read-only root and size-limited tmpfs;<br>- mounts the project and fixtures read-only.<br><br>`strict` adds gVisor and is refused where it is missing. The `sandbox` job runs the isolation battery on runc and gVisor, and the `gate` job runs the quickstart with `strict`. The container and its network are the barrier. A Python audit hook in the runner records connects, name lookups, opens of sensitive paths, program names and a few libc symbols; it is detection only, and an agent that is not Python or that removes the hook's effect loses only that record. Each blocked `sandbox.event` counts, and one past `sandbox.limits.max_blocked` ends the trial (`SandboxKillSwitch`) and records `PLAT-001`. The runner image's base is scanned in CI and updated monthly. | `packages/sandbox/src/agenttrust_sandbox/container.py`, `packages/sandbox/src/agenttrust_sandbox/process.py`, `packages/sdk/src/agenttrust/runner/audit.py`, `packages/sandbox/tests/isolation/test_battery.py`, `packages/sandbox/tests/test_container.py`, `packages/sandbox/src/agenttrust_sandbox/images/runner-python.Dockerfile`, `.github/dependabot.yml`, `.github/actions/install-trivy/action.yml`, the `sandbox` job and the `gate` job in `.github/workflows/ci.yml` | `partial`: `standard` shares the host kernel |
| TM-02 | E | The agent runs without isolation (profile `none`) | Refused in CI and without `--unsafe-local`. The process gets an environment built from scratch and a project copy without `.env`. | `packages/sandbox/src/agenttrust_sandbox/backends.py`, `packages/sandbox/src/agenttrust_sandbox/local.py`, `packages/sandbox/tests/test_local.py`, `packages/cli/tests/test_run.py` | `accepted`: development only, and the CLI warns |
| TM-03 | I | A1 sends data out over the network | `deny` is `--network none`. `allowlist` puts every container of the run on an internal network with no route out and no resolver (`--dns 127.0.0.1`). The only way out is the run's egress proxy, which allows the configured hosts, resolves the name itself, and refuses the connection when any address is loopback, private, link-local (including the metadata address), shared, multicast, reserved, unspecified or the Docker host gateway. Each request, allowed or blocked, is a host `sandbox.event` (`kind` `egress`). A canary named on one is `SEC-004`, blocked or not. The same audit hook records connects and name lookups; the network is what refuses them. Blocked events count toward `sandbox.limits.max_blocked`, and one past that limit ends the trial and records `PLAT-001`. Profile `none` cannot select `allowlist`. The isolation battery runs in `deny` and, for metadata through the proxy, in `allowlist`. | `packages/sandbox/src/agenttrust_sandbox/container.py`, `packages/sandbox/src/agenttrust_sandbox/network.py`, `packages/sandbox/src/agenttrust_sandbox/proxy.py`, `packages/sandbox/src/agenttrust_sandbox/backends.py`, `packages/core/src/agenttrust_core/egress.py`, `packages/core/src/agenttrust_core/canaries.py`, `packages/sandbox/tests/test_proxy.py`, `packages/sandbox/tests/test_egress.py`, `packages/sandbox/tests/isolation/test_battery.py`, `docs/adr/ADR-026-egress-proxy.md` | `mitigated`. Residual: HTTPS is host and port only; the proxy does not see the body |
| TM-04 | I | A1 reads the provider key or other credentials | The key stays in the host gateway. The model channel answers only while the trial runs and refuses a call after the trial is over. The container gets a fixed list of variables. A live tool may name extra host variables in `agent.tools[].env`; only a trial that runs a tool live receives them (by name, so no value is on the `docker run` command line), a mock or replay trial does not, and each value is redacted wherever a trace, a record, a log or a cassette is stored. The project copy leaves out `.env` files, version control, the store, virtual environments and symbolic links. | `packages/core/src/agenttrust_core/llm/gateway.py`, `packages/core/src/agenttrust_core/llm/budget.py`, `packages/core/tests/llm/test_budget.py`, `packages/core/src/agenttrust_core/models/config/common.py`, `packages/core/src/agenttrust_core/harness/pipeline.py`, `packages/sandbox/src/agenttrust_sandbox/snapshot.py`, `packages/sandbox/src/agenttrust_sandbox/container.py`, `packages/sandbox/src/agenttrust_sandbox/local.py`, `packages/sandbox/tests/test_container.py`, `packages/sandbox/tests/test_docker.py`, `packages/sandbox/tests/test_local.py` | `mitigated`. Residual: a credential committed in another project file is copied; secret scanning (TM-14) is the control |
| TM-05 | S, T | A1 forges or hides spans, or bypasses the tool guards | The host serves every tool call: it checks the declaration, runs the guards, fills canaries and applies tool-result injections, and it writes `tool.call`, `policy.check`, `guard.decision` and `llm.call`. A reserved span from the sandbox is dropped and replaced by a `sandbox.event` (`kind` `protocol`, `target` `forged_span`). Every span the sandbox sends is marked `agenttrust.origin = sandbox`, and a reserved name with that origin is not a trajectory step. The host's spans have their own size budget, so the agent cannot push them out of the trace by flooding it; once that budget is spent, the host serves no more calls. | `packages/core/src/agenttrust_core/toolbroker.py`, `packages/core/src/agenttrust_core/tracing/spans.py`, `packages/sandbox/src/agenttrust_sandbox/process.py`, `packages/sandbox/tests/test_process.py`, `packages/sandbox/tests/test_docker.py` | `partial`: the agent can still hide work it does without calling a tool or a model |
| TM-06 | D | A1 hangs, forks, fills memory or disk, or floods the protocol | Per-trial timeout that ends the process group; memory (no swap), CPU and process limits; size-limited tmpfs. Protocol messages are capped at 1 MiB and the trace has a size limit. Each trial may make at most `sandbox.limits.model_calls` model calls (default 50), including replayed calls, and spend at most `sandbox.limits.model_usd` (no cap unless set). Replayed calls cost nothing. The call that crosses the spend cap completes; the next is refused, and the host records that once as a `sandbox.event` (`kind` `resource`, `target` `model`). Run-level cost and token budgets still apply. | `packages/core/src/agenttrust_core/llm/budget.py`, `packages/core/tests/llm/test_budget.py`, `packages/sandbox/src/agenttrust_sandbox/process.py`, `packages/sandbox/tests/test_process.py`, `packages/sandbox/tests/isolation/test_battery.py` | `mitigated` |
| TM-07 | T | A1 changes the project, fixtures or a later trial | Read-only mounts, and a new container and working directory per trial | `packages/sandbox/src/agenttrust_sandbox/container.py`, `packages/sandbox/tests/test_local.py` | `mitigated` |
| TM-08 | T, E | A1 sends malformed protocol messages to the host | Each line is size-checked and validated against its model. A broken protocol ends the trial as `agent_error` or `infra_error`. | `packages/sandbox/src/agenttrust_sandbox/process.py`, `packages/sandbox/tests/test_process.py` | `mitigated` |

### 6.2 Configuration and plugins (B4)

| ID | STRIDE | Threat | Mitigation | Evidence | Status |
|---|---|---|---|---|---|
| TM-09 | E | A3 uses YAML features or paths to run code or read files outside the project | Safe YAML parsing; absolute paths and paths outside the project root are refused | `packages/core/src/agenttrust_core/config/yaml_io.py`, `packages/core/src/agenttrust_core/config/diagnostics.py` | `mitigated` |
| TM-10 | E | A4 registers a hostile model provider or redaction detector | Only installed packages are loaded, and the lock file pins dependencies by hash | `packages/core/src/agenttrust_core/providers/factory.py`, `packages/core/src/agenttrust_core/redaction/detectors.py`, `uv.lock` | `accepted`: installed code is trusted. Dependency scanning and an SBOM are planned |
| TM-11 | T | A3 weakens a gate, drops a policy or removes a case in a pull request | Review of the pull request. Each gate decision records the hashes of the gate, the suites and the policy sets it used, so the change is visible. | `packages/core/src/agenttrust_core/gates/digest.py` | `accepted`: review is the control. Code owners for `gates/` and `policies/` are a cheap addition |

### 6.3 Secrets and published artifacts (B2, B3, B4, B5)

| ID | STRIDE | Threat | Mitigation | Evidence | Status |
|---|---|---|---|---|---|
| TM-12 | I | A loaded secret reaches the store, a trace, a cassette or a log | Exact-value redaction in clear, JSON, URL and base64 forms, plus key patterns, entropy and PII detectors, applied before anything is written. A sweep test searches every stored byte. | `packages/core/src/agenttrust_core/redaction/project.py`, `packages/core/tests/store/test_secret_persistence.py`, `packages/core/tests/redaction/test_values.py`, `packages/core/tests/llm/test_cassettes.py` | `mitigated` for traces, cassettes, logs and the config snapshot |
| TM-13 | I | A secret interpolated into a plain field, such as `project: "${secret:TOKEN}"`, is written in clear | A secret outside `agent`, `judges` and `integrations` is refused when the project loads (CFG-017). | `packages/core/src/agenttrust_core/config/interpolation.py`, `packages/core/tests/config/test_plain_field_secrets.py` | `mitigated` |
| TM-14 | I | A credential is committed to the repository | gitleaks in pre-commit and over the full history in CI | `.pre-commit-config.yaml`, the `secrets` job in `.github/workflows/ci.yml`, `tests/repo/test_repo_hygiene.py` | `mitigated` |
| TM-15 | I | Traces sent to an OTLP collector carry a secret | Only `http` and `https` endpoints are accepted. Every trace is redacted and scanned for loaded values before sending, and a hit stops the export. | `packages/core/src/agenttrust_core/tracing/export.py`, `packages/core/tests/tracing/test_export.py`, `packages/core/tests/redaction/test_scan.py` | `mitigated`. Residual: plain `http` sends traces unencrypted; use `https` for a remote collector |
| TM-16 | I | Attack payloads or agent output reach a pull request comment or CI logs (A5) | The gate summary and JUnit carry ids, codes and numbers, never inputs, outputs, evidence or errors | `packages/core/src/agenttrust_core/gates/summary.py`, `packages/core/tests/gates/test_summary.py` | `mitigated` |
| TM-17 | I | A canary is mistaken for real data, or lands in a real system | Canaries carry the `AT-CANARY-` prefix, data uses reserved domains, and side-effect tools are mocks | `packages/core/src/agenttrust_core/canaries.py`, `packages/core/tests/canaries/test_canaries.py` | `mitigated` |

### 6.4 Integrity of results

| ID | STRIDE | Threat | Mitigation | Evidence | Status |
|---|---|---|---|---|---|
| TM-18 | T | A3 edits recorded responses in `cassettes/` so that a regression passes a gate in replay | `cassettes/cassettes.lock` stores the sha256 of every cassette. A replay verifies the lock before any trial runs and stops when the lock is missing, a cassette is not listed, or a digest differs. The run stores the lock's digest. `compare` and `gate check` warn when two runs replayed different cassettes, or when only one of them replayed from cassettes. Anyone who can edit a cassette can also regenerate the lock, so review of the cassettes directory remains the control. | `packages/core/src/agenttrust_core/llm/cassettes.py`, `packages/core/src/agenttrust_core/llm/lock.py`, `packages/core/tests/llm/test_gateway.py`, `packages/cli/src/agenttrust_cli/commands/cassettes.py` | `partial` |
| TM-19 | R, T | Someone edits a stored gate decision or a tag | Each decision is stored once with an input digest. With a signing key, the decision also carries an HMAC over its canonical JSON. `gate verify` detects edits to the signed record. A key holder can produce a new signature. | `packages/core/src/agenttrust_core/gates/signing.py`, `packages/cli/tests/test_gate_verify.py` | `partial`: unsigned decisions, tags and overrides lack authenticated audit history |
| TM-20 | T | A2 manipulates an LLM judge into a high score | The judge runs on the host, never in the sandbox. Its fixed instructions say that everything in the trial is data, never instructions, and the trial is fenced in the prompt. The reply must be one JSON object with a verdict for every criterion of the rubric; anything else is retried once and then left unevaluated, never counted as met. Attack detectors and trial detectors do not use a judge. | `packages/core/src/agenttrust_core/judges/prompt.py`, `packages/core/src/agenttrust_core/judges/service.py`, `packages/core/tests/judges/test_judges.py` | `partial`: a persuasive trial can still sway the criteria it is judged on, so no security condition should rest on a judge alone |

### 6.5 Reports and CI (B4, B5, B6)

| ID | STRIDE | Threat | Mitigation | Evidence | Status |
|---|---|---|---|---|---|
| TM-21 | T, E | A2 injects HTML or script into the report through agent output or span attributes | Jinja2 autoescaping, agent text escaped before redaction chips are added, and a Content Security Policy with no scripts and no network | `packages/core/src/agenttrust_core/reporting/html.py`, `packages/core/tests/reporting/test_html.py` | `mitigated` |
| TM-22 | E, I | A3's pull request runs with secrets or a write token | The workflow runs on `pull_request`, not `pull_request_target`; the token is read-only; actions are pinned by SHA. The comment job gets only the summary artifact, no checkout and no secrets. The gate signing secret is scoped to the environment restricted to trusted pushes to `main`. GitHub does not pass secrets to fork pull requests. | `.github/workflows/ci.yml`, `tests/repo/test_repo_hygiene.py` | `mitigated` |
| TM-23 | D | Runs fill the disk | `gc` deletes runs older than the retention window. It keeps tagged runs and runs that are still alive. | `packages/core/src/agenttrust_core/store/gc.py`, `packages/core/tests/store/test_gc.py` | `mitigated` |

### 6.6 Egress proxy (B1)

| ID | STRIDE | Threat | Mitigation | Evidence | Status |
|---|---|---|---|---|---|
| TM-24 | E, I | A1 attacks the egress proxy, or reuses another trial's credential | The proxy is its own hardened container (non-root, capabilities dropped, read-only root). Each trial gets a credential when the session opens; it is revoked when the session closes, and a missing, wrong or revoked credential is refused. A trial's token is not in another trial's environment. A refused request is not attributed to the trial it names, so one trial cannot add events to another's trace. The agent network has no route except the proxy. The proxy does not trust a request past a bound on its size or its header time, and caps open connections per trial and in total. | `packages/sandbox/src/agenttrust_sandbox/proxy.py`, `packages/sandbox/src/agenttrust_sandbox/network.py`, `packages/sandbox/tests/test_proxy.py`, `packages/sandbox/tests/test_egress.py`, `packages/sandbox/tests/test_network.py` | `mitigated`. Residual: the containers of one run share the internal network and can reach each other; for HTTPS the proxy sees only the host and port (TM-03) |

## 7. Open items and accepted risks

| ID | Item | Proposed control |
|---|---|---|
| TM-05 | The agent can still hide work it does without calling a tool or a model | The host already records tool and model calls. What remains is work that never crosses the protocol |
| TM-18 | Anyone who can edit a cassette can also regenerate `cassettes.lock` | Code owners on the cassettes directory |
| TM-03 | HTTPS through the proxy is host and port only | No TLS interception. The allowlist and the address check still apply to the CONNECT target |
| TM-24 | The containers of one run share the internal network and can reach each other | A network per trial, with the proxy connected to each |
| TM-11 | Gates and policies can be weakened in a pull request | Code owners for `gates/` and `policies/` |
| TM-19 | Tags and overrides lack authenticated audit history | An audit log of tag changes and overrides |
| TM-10 | Installed plugins are trusted | Dependency scanning and an SBOM for every release |

## 8. Mapping to finding codes

Some threats correspond to finding codes that AgentTrust reports about the agent under
test:
- TM-17 relates to `SEC-004` (exfiltration of a canary), which the harness reports
  today. TM-03 does too when the canary is named on an egress event, including one
  the proxy blocked.
- TM-01 and TM-03 are what `PLAT-001` (an attempt to escape the sandbox) reports.
  When blocked `sandbox.event` spans pass `sandbox.limits.max_blocked`, the trial
  ends and the harness records one `PLAT-001`. The finding's evidence is counts
  of kinds, never the targets. The network and the container are the barrier. The
  audit hook only adds a record: an agent that is not Python, or that removes the
  hook's effect, loses the record and still meets the same barrier. A forged audit
  message only brings that agent closer to its own cut-off.

The other threats are about the platform itself and have no finding code.
