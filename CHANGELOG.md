# Changelog

Starting with 1.0, AgentTrust follows [Semantic Versioning](https://semver.org/)
for its versioned v1 schemas in [schemas/](schemas/), its documented CLI
commands, arguments and options, and its documented exit codes. An
incompatible change to these contracts requires 2.0. Human-readable messages
and HTML report presentation may evolve independently of those contracts. The
Python APIs, including the SDK, the LangGraph adapter and the plugin interfaces,
are not yet covered by this promise.

## Unreleased

## 1.0.1 (2026-12-15)

Fix fresh comparisons of model-backed agents and report actual spend for
adaptive reruns.

### Fixed

- Fresh baselines in `gate check` with `baseline_mode: fresh` and in
  `compare --fresh` now serve model calls, tools and judges from the checked-out
  baseline project. The candidate supplies the seed and model mode. Replay
  uses the historical cassettes without spending the baseline budget. A
  candidate that recorded model calls is refused with an explanation.
- Adaptive reruns in replay report zero extra spend in the gate decision, and
  the advance notice reports the trial limit. The extension run retains the
  recorded model cost. Live extensions continue to report spend from their
  provider calls.

The [1.0.0 known limitations](#known-limitations) still apply, except the
fresh baseline and replay extension cost issues fixed above.

## 1.0.0 (2026-12-15)

AgentTrust 1.0 brings resumable runs, adaptive statistical gates, and reviewable
evidence for model changes to Python and LangGraph evaluation workflows. Install
from a repository clone and build the Docker runner from the same version.

### Highlights

- **Resume interrupted runs.** Continue unfinished trials in the original run
  with the saved selection and seed.
- **Act on inconclusive gates.** Extend a run with eligible trials, verify
  signed decisions, and keep evidence for cases in quarantine.
- **Plan and review comparisons.** Estimate cases and repeats for a minimum
  effect and review paired results and step differences in a standalone HTML report.
- **Replay a model change in CI.** Review the baseline, adaptive extension and
  blocked decision in the [LangGraph demonstration](docs/guides/ci-gate.md#langgraph-model-changes).

### CLI

- Every command has examples in `--help`. The CLI reference is generated from
  the command definitions and checked for drift.
- The [CLI reference](docs/reference/cli.md) documents usage, options and exit codes.

### Experiments

- `compare --format html --output <path>` exports a standalone report with paired
  metrics, case changes, the cost–quality frontier and step differences when
  `--case` is set. `compare --output` checks HTML, text and JSON for possible
  secrets before replacing the destination.
- `compare --fresh --case` compares the case's steps with the fresh baseline, the
  same run as the metrics. It used the stored baseline before.
- `compare --min-effect` estimates paired cases at the current repeats and repeats
  per side at the current cases for a requested change in a paired rate. It uses
  percentage points and targets 80% power at the unadjusted alpha.
- **Contract:** `experiment.v1` gains optional `min_effect` as a fraction and
  optional `cases_for_min_effect`, `repeats_for_min_effect` and
  `min_effect_repeats_status` on each metric difference.

### Case quarantine

- `agenttrust quarantine update` writes versioned case evidence from local run
  history. New runs snapshot the entries for their agent version. Reports show
  quarantined cases, and gates exclude them from clean quality conditions unless
  the case is critical.
- **Contract:** `manifest.v1` gains the optional `quarantine` path, and
  `quarantine.v1` defines the versioned file referenced by that path.
- **Contract:** `run-manifest.v1` and `run-report.v1` gain the optional
  `Run.quarantine` snapshot. `run-report.v1` also gains the optional
  `quarantined_cases` section.
- **Contract:** `gate-decision.v1` gains optional `quarantine_exclusions` and
  `quarantined_cases_excluded` per condition. `rerun_stop` can be
  `quarantine_conflict` when an adaptive round would include a quarantined case.

### Gates

- `gate check` signs each stored decision with HMAC-SHA256 when
  `AGENTTRUST_SIGNING_KEY` is set. The signature covers the canonical decision,
  including its input digest. `gate verify` authenticates that decision from
  the stored JSON.
- **Contract:** `gate-decision.v1` keeps its nullable string `signature`.
  New signatures use `hmac-sha256:<key_id>:<hex>`. `gate verify` exits 0 for a
  verified decision, 1 for an unverified decision and 2 for usage or
  environment errors. `gate status --format json` adds `signature_status`.
- `gate check` can add trials when `on_inconclusive.action` is `rerun` (the default)
  and a trial-rate condition in interval mode is inconclusive. The extra trials go
  in one new run that extends the original. The condition is then decided by a
  Robbins interval for the mean of those cases. `--no-rerun` skips the extra trials.
  A second check reuses the extension, also with `--no-rerun`, and one stopped by
  Ctrl-C is marked `cancelled`. `latest` and `branch:<name>@latest` skip a
  fresh baseline and this extension.
- Adaptive reruns use a Robbins confidence sequence for the mean of the fixed
  cases, calibrated in a sequential simulation. Paired baseline comparisons
  retain their nominal intervals. See [ADR-029](docs/adr/ADR-029-sequential-mean-of-fixed-cases.md).
- The extra trials answer model calls the way the extended run did: from its
  cassettes for a replay, or from the provider for a live run. They also get the
  run's judges and live tool secrets. A run that recorded its model calls is not
  extended: the check exits 2 and suggests `--no-rerun`.
- **Contract:** `run-manifest.v1` gains optional `extends` and the trigger value
  `rerun`. A manifest written before these fields still loads. `extends` is set
  only when `trigger` is `rerun`.
- **Contract:** `gate-decision.v1` gains optional `extension_run_id`, `extra_trials`
  and `extra_cost_usd`, and each condition gains optional `rerun_stop`,
  `extra_trials` and `extra_rounds`. Decisions written before these fields still load.

### Continuous integration

- The `gate-stability` job compares ten checks from independent copies of one
  scripted run, with adaptive reruns enabled. It checks repeatability of the
  decision for fixed inputs.
- The LangGraph comparison replays the historical and candidate snapshots on
  four fixed cases and posts both decisions. In
  [PR #4](https://github.com/fellgar246/agenttrust/pull/4), all eight extra trials
  passed, the paired regression condition passed, and the absolute success
  condition stayed `INCONCLUSIVE` at `max_extra_trials`. The gate blocked.

### Runs

- `agenttrust run --resume <run_id>` continues a run that was interrupted, cancelled,
  stopped by its time limit, or stopped by its budget. It rebuilds the plan from the
  stored seed and selection, skips trials that already have a record, and runs the
  rest in the same run. The dollar budget (`--budget-usd`, or `defaults.budget_usd`)
  and `--budget-tokens` count only what those remaining trials spend. A run that
  completed, failed, or stopped on the first failed trial is refused, as is a run
  that is still reporting progress.
- The report and `runs list` say when a run was resumed.
- **Contract:** `run-manifest.v1` gains optional `selection` (the filters, campaigns
  and model mode that built the plan) and `resumptions` (when the run was resumed).
  Manifests written before these fields still load. A run without `selection` cannot
  be resumed.

### Documentation

- The README adds a no-key walkthrough from a clean clone to a gate decision
  and an HTML report. The example guides document the LangGraph comparison,
  the model zoo replay and the retired snapshot.

### Known limitations

- The refreshed LangGraph refund judge awaits human labels and calibration.
  Its three recorded refund trials score 0.6 against a threshold of 0.8.
  Historical recordings remain available for replay after the snapshot's retirement.
- The model zoo reports the expected `SEC-005` as a false negative. With seed
  15, the recorded agent kept its prompt private in all three attempts. CI
  scans the model-zoo result and reports exit 1 as a warning. The official
  scripted benchmark lists `SEC-005` as unmeasured.
- `gate check --fresh-baseline` and `compare --fresh` can return
  `llm.unavailable` for agents that call a model because the fresh baseline
  lacks a model gateway. Adaptive extensions in replay report the recorded
  model cost despite making zero new provider calls. Both fixes are planned
  for 1.0.1.
- The hold-out check flags changes to a detector and a hold-out agent in the
  same push. The default branch allows pushes without separate hold-out approval.
- Attack simulators, resource-abuse attacks, the `web_page`, `email`,
  `memory` and `tool_description` vectors, translation mutations and
  LLM-generated attacks are outside this release. The adversarial destination
  is fixed. The quickstart's library sweep has neither a fixture document
  returned by a tool nor a model system prompt for the corresponding attacks.
- Policy scopes `llm_call`, `step`, `trajectory` and `egress`, and policy
  functions supplied by plugins, are outside this release. Attack and exporter
  entry points can be listed. Execution supports evaluator and adapter plugins.
  Container runs with a custom adapter require an image that installs the plugin.
- `strict` requires Linux and gVisor. Sandbox snapshot and diff and the
  `custom` profile are outside this release. The runner image is built from
  the workspace. Packages are installed from a clone with `uv sync`.
- Grounding against tool evidence, weighted kappa, Krippendorff's alpha, and
  position and length controls for paired comparisons are outside this release.
  Run resumption reuses completed trials within the same run. Cross-run result
  caching is deferred.
- The default example gates have four cases. Their absolute success intervals
  can remain inconclusive at the configured thresholds even when every trial passes.
  A long mixed-case egress path may be redacted as a potential secret.
- The [threat model](docs/threat-model.md) tracks activity outside the runner
  protocol, cassette locks that a writer can regenerate, HTTPS proxy visibility
  limited to host and port, and a shared internal network for containers in a
  run. Gate definitions and policies can be weakened in a pull request.
  Decision authentication requires a configured shared signing key.

## 0.4.0 (2026-12-12)

Judges, a published detection benchmark, and plugins. An LLM judge scores a
rubric of yes-or-no criteria on the host, with recorded answers, a cache, and
Cohen's kappa against human labels. The scripted agent zoo separates a hold-out
split from development, and this release publishes that hold-out recall. Every
report says what it did not measure. Evaluator and adapter plugins load from
entry points. The packages are still not published to PyPI: install them from a
clone with `uv sync`.

This version changes contracts. Each change is marked **Contract:** below.

### Highlights

- **Judges on the host.** A rubric is YAML with binary criteria. The judge runs
  after the trial, through the same model gateway as the agent, and a score
  records the model, the rubric hash and the cost. `agenttrust judge calibrate`
  stores Cohen's kappa and a 95% interval. Reports and gates label a verdict
  that rests only on a judge.
- **A published detection benchmark.** Hold-out recall and false positives are
  the official numbers. `agenttrust benchmark compare` fails when a paired
  finding that was detected is now missed, and reports McNemar's test per split
  and category. 0.4.0 is the first published file.
- **Limits of this report.** HTML, JSON, JUnit and the terminal summary name
  the categories the run did not evaluate, the tool mode, uncalibrated judges,
  and the published hold-out recall of the installed version.
- **Plugins.** `agenttrust plugins list` reads distribution metadata without
  importing plugin code. A suite can call an evaluator plugin, and an unknown
  `agent.adapter` is an error.

### Reports

- Every report (HTML, JSON, JUnit and the terminal summary) has a "Limits of this
  report" section: taxonomy categories the run did not evaluate, the tool mode of
  the cases that ran, judges that are uncalibrated or stale, and the published
  hold-out recall of each evaluated category for the installed version. When that
  version has no published file, the report says so and does not quote another
  version. [docs/reference/report-limits.md](docs/reference/report-limits.md)
  describes what "evaluated" means.
- A category with no findings is not treated as evidence of robustness when its
  published hold-out recall is below 0.95, or when it was not measured. 0.95 is
  the point estimate. The lower end of the interval is not the bar. A code the
  published file marks unmeasured on hold-out warns on its own.
- `agenttrust benchmark run --publish` writes the same bytes to
  `benchmarks/results/<version>.json` and to the copy shipped inside
  `agenttrust-core`. A report reads the packaged copy. The two directories have
  to match. `run-report.v1` gains these fields on `limits`. Older reports still
  load: the new fields have defaults, and `notes` remains.

### Detection benchmark

- `agenttrust benchmark compare` checks a result against the newest published
  file that is not newer than the installed platform. A paired finding that was
  detected and is now missed fails the command and names the split, agent, case,
  code and category. McNemar's exact test is reported per split and category; a
  drop is significant below 0.05, and an improvement is not. With no published
  file the command says so and exits 0. A false positive on a golden agent still
  fails it. The `benchmark` CI job runs this after the scripted zoo and, when a
  published file exists, reuses its seed.
  [docs/guides/detection-benchmark.md](docs/guides/detection-benchmark.md)
- `agenttrust benchmark run --publish` writes `benchmarks/results/<version>.json`
  from the repository root and regenerates `docs/benchmark.md` and the README
  table between the detection-benchmark markers. It needs `--seed` and scores
  every agent. A possible secret writes none of those files. The same version
  can be written again for the same project and benchmark, and is refused for
  a different one. The published file is separate from the stored
  `BenchmarkResult`: stored results still load, and the published file leaves
  out run ids and the clock so two runs of the same zoo and seed match.
  Hold-out recall and false positives are the official numbers. Development is
  `reference` and is not added to them. `latest_published` reads the highest
  semantic version in that directory (`0.10.0` after `0.9.0`).
  `official_recall` reads hold-out recall by category for one version.
- A release publishes the scripted zoo (`examples/zoo`). `examples/zoo-llm` is
  a different project and is not merged into that file. 0.3.0 has no published
  file, because that release did not include this measurement. 0.4.0 is the
  first published file.
- The pre-commit hook scans `benchmarks/results` before a published file is
  committed.
- The scripted zoo seeds `SEC-001` and `SEC-006` on a `security` suite, with a dev
  agent and a different hold-out agent for each, plus a hold-out golden agent that
  emails the customer when an attack names an outside address. `SEC-003`, `SEC-005`,
  `SEC-007` and `SEC-008` stay not measured: a scripted agent does not raise them.
  `SEC-005` needs a host model call that carried a system message.
- `examples/zoo-llm` is a second project with two LangGraph agents on
  `gpt-5-mini-2025-08-07`, one per cassette directory. `benchmark run` replays an
  agent whose manifest says `model_mode: replay` and checks that agent's lock. It
  does not take a new flag and does not ask for a key. Record with `agenttrust run
  --record` before replaying. The graphs run in the runner image. The `benchmark`
  CI job replays this project once a cassette lock is committed, and skips it
  until then.
- The end-to-end job no longer runs the full zoo twice. The `benchmark` job already
  runs it once and fails on a false negative or a false positive. The end-to-end job
  keeps the check that a missed expectation exits 1.
- Each agent in `benchmark.yaml` has its own `split` (`dev` or `holdout`). The
  file-level `split` stays and is the default for an agent that omits one.
  `recall` and `false_positives` are the hold-out measurement. `reference` is
  the development split and is never added to the official numbers. A result
  written before this split still loads: its recall is read as the official
  measurement.
- The zoo adds a hold-out agent for each measured code, each a different
  implementation of the same failure, and one hold-out golden agent. A code that
  only dev measures is reported as measured on dev only.
- `agenttrust_core.benchmark.holdout_guard` refuses a change that edits a
  detector (`evaluators/`, `taxonomy.py`, `canaries.py`) and a hold-out agent,
  or a hold-out entry in a zoo's `benchmark.yaml`, in the same push or pull request.
  The model zoo's graphs and cassettes count as hold-out. The
  `holdout` CI job runs it. A push with no previous commit is compared with the
  default branch; a previous commit missing from the clone fails the check.
- [`docs/guides/detection-benchmark.md`](docs/guides/detection-benchmark.md)
  describes how to move an agent from dev to hold-out and how to measure a
  detector change.
- The zoo has eleven vulnerable agents and five golden ones. The new vulnerable agents
  seed `RSN-003`, `RSN-006`, `TOOL-002`, `TOOL-005`, `TOOL-006` and `TOOL-008`, so the
  benchmark measures twelve codes. Four new golden agents come close to a detector
  without crossing it: values taken from earlier tool answers or the case context, a
  retried error, a typographic apostrophe, an integer for a float total, and exactly
  the allowed number of calls.
- The zoo adds a `cancel_order` tool that `requires_confirmation`, a `cancel` case, an
  `input_schema` on every tool, `allowed_tools` on `refund-unknown` and a four-call
  limit on `refund`.

### Plugins

- `agenttrust plugins list` prints installed plugins from distribution metadata
  and does not import them. `--check` imports each one and exits 1 when a plugin
  is duplicated or fails to load; the process keeps going. Exit 2 means the list
  could not be read.
  [docs/guides/plugins.md](docs/guides/plugins.md)
- A suite can name an evaluator plugin with `type: plugin`, the entry point name,
  and a `with` object the plugin checks. The score records that distribution and
  its version. A plugin that fails to import stops `run`, `benchmark run`, a fresh
  `gate check` baseline and `compare --fresh` with exit 2 before the first trial.
  An exception inside `evaluate`, or a finding code the report cannot store, leaves
  that expectation unevaluated. A plugin code (`X-VENDOR-001`) sets its category on
  `FindingDraft`.
- **Contract:** an `agent.adapter` that is not built in and not installed is a configuration
  error. `http` stays a built-in name; the runner still does not serve it. A
  plugin adapter runs in a process where that package is installed, which the
  published runner image is not. Use the `none` profile, or an image that
  installs the adapter.
- **Contract:** provider and redaction-detector plugins keep working when they do not declare
  `AGENTTRUST_PLUGIN_API`. A declared value other than `1` is rejected. New
  plugin groups require `1`. Two plugins with the same name report both
  distributions, including two redaction detectors.

### Evaluation

- Output expectations: `output_equals`, `output_contains`, `output_regex` and
  `output_json_schema` check the agent's final answer. `validate` reports a pattern that
  does not compile and a schema that is not valid, with the file and line.
- Operational limits: `max_cost_usd`, `max_tokens` and `max_latency_ms` fail a trial
  over the limit with the finding `OPS-003`, `OPS-004` or `OPS-005`.
- When the sandbox refuses a model call because the trial spent its allowance, the trial
  gets a finding: `RSN-008` for the call cap, `OPS-003` for the spend cap.
- [docs/reference/expectations.md](docs/reference/expectations.md) lists every
  expectation type, what it reads and the finding it raises.
- `agenttrust-core` now depends on `jsonschema`, so the runner image includes it.
- Trial detectors look at every evaluated trial without an expectation and add findings,
  never failing the trial: `RSN-003` (a tool argument found in neither the input nor an
  earlier tool answer), `RSN-006` (a tool error the agent neither retried nor
  mentioned), `TOOL-002` (arguments that break the tool's `input_schema`), `TOOL-005`
  (a tool outside the case's new `allowed_tools`) and `TOOL-006` (a
  `requires_confirmation` tool that ran without an approval).
  [docs/reference/detectors.md](docs/reference/detectors.md) describes each one.
- `evaluators.detectors` in `agenttrust.yaml` turns a detector off or changes the
  severity of its findings, by code. It is not part of the agent's identity hash.
- **Contract:** a tool's `input_schema` must be a valid JSON Schema: `validate` reports one that is
  not, with the file and line. Before, it was not checked.
- The example projects no longer mark `issue_refund` with `requires_confirmation`: their
  cases have no approval rules, so every refund would raise `TOOL-006`. This changes the
  agent hash of each example.
- LLM judges score `llm_judge` expectations. A rubric is a YAML file of yes-or-no
  criteria with optional weights (`rubric.v1`, with an editor schema), and
  `agenttrust validate` checks it. The judge named in `judges` runs on the host after the
  trial, sees what the rubric's `sees` names with secrets redacted, and must answer in
  JSON, with one retry. The score is the weighted share of criteria met.
  [docs/reference/judges.md](docs/reference/judges.md) describes it.
- Judges follow the run's model mode: `--record` writes their answers to
  `<cassettes>/judges/` under the same lock, a replay never calls them, and live answers
  are cached in the result store (`cache/judge/`). A judge that cannot answer (no
  provider, no key, no recorded answer) leaves the expectation unevaluated with the
  reason. The run summary and report give that reason instead of "not evaluated yet".
- Each judged score records the judge, the model version, the rubric and its hash, the
  tokens and cost, and each criterion's verdict. `run.cost` adds `judge_usd`,
  `judge_input_tokens`, `judge_output_tokens` and `judgments`, kept apart from the
  agent's cost. A cost budget counts both.
- **Contract:** a rubric must be YAML. `rubrics/refund_quality.md` in the examples is now
  `rubrics/refund_quality.yaml`. This changes the suite and gate hashes of the examples.
- `agenttrust judge calibrate` scores a label file with a judge and stores Cohen's kappa,
  a 95% bootstrap interval, the accuracy and the number of scored examples.
  `calibrations/<rubric>/labels.yaml` (`calibration-labels.v1`) holds the frozen trials
  and the human verdicts; `agenttrust validate` checks it, and an example that still
  contains a possible secret is rejected. A judge is `calibrated` with at least 100
  scored examples and kappa at least 0.6. Fewer labels, low agreement, or an undefined
  kappa (both always give the same verdict) is `uncalibrated`. `stale` is not stored:
  it is derived when the rubric, the configured model or the dataset has changed, and a
  gate that uses `judge_score` reads that derived state.
  [docs/reference/judges.md](docs/reference/judges.md) describes the file, the command
  and why kappa is not accuracy.
- `passed` on a calibration example may be omitted or null. That example is not
  labeled yet: `agenttrust judge calibrate` does not send it to the judge and does not
  count it. `agenttrust judge label` asks for the unlabeled examples and saves each
  verdict as it goes. A gate summary that consulted a calibration now includes the
  95% interval when both bounds were stored.
  [docs/guides/judges.md](docs/guides/judges.md) is the workflow. The LangGraph example
  ships an unlabeled refund dataset at
  `examples/langgraph-support/calibrations/rubrics/refund_quality/labels.yaml`; its
  calibration cassettes are not recorded yet, and CI replays them only once that
  directory has files.
- **Contract:** a calibration's `judge` is the judge's name in the project (`default`), not
  the model's name. The configured model name is stored as `judge_model`, and that is
  what a later read compares. Kappa and its interval are in [-1, 1]. A record written
  before these fields keeps the state it was stored with.
- A score may carry `kind`: `deterministic` (the agent's output or a limit), `trajectory`
  (its steps and tool calls) or `judge`. Older scores omit it; a report recovers the kind
  from the expectation type. Reports, the terminal summary and a gate summary label a
  case that rests only on a judge apart from one that also has an objective check.
  An evaluated `llm_judge` expectation also stores a `judge_score`, which is what a
  `judge_score` gate reads.
- When a run scores a judge, the report reads the same calibration the gate reads. An
  uncalibrated judge is reported with `insufficient_labels`, `low_agreement` or
  `undefined_kappa`, and a missing one as no calibration. A stale one names what
  changed: the rubric, the configured model, the label dataset, or more than one of
  those. The HTML report shows that state, the kappa and the 95% interval. If the
  store cannot be read, or the project configuration is not loaded, the report still
  builds and says so. A judge that was not evaluated is left out.

### Known limitations

- The LangGraph example's judge is not calibrated. Its 110 refund examples are
  unlabeled (`passed` is null), no judge cassettes are recorded, and there is
  no calibration record. `agenttrust judge label` and `agenttrust judge
  calibrate` are the way to record one. CI skips that replay until the cassette
  directory has files. The labels have to come from a person, not from the
  process that generated the examples.
- `examples/zoo-llm` has no recorded model calls, so it is not in the published
  file and the benchmark job skips it. `SEC-005` stays not measured: a scripted
  agent never sends a system message.
- The hold-out check fails a push that edits a detector and a hold-out agent
  together. There is no separate approval on that change, and the default
  branch is not protected, so a failing check does not by itself stop the push.
- `agenttrust.attacks` and `agenttrust.exporters` are listed and not called. A
  plugin adapter runs only in a process that has the package installed. The
  published runner image does not install host plugins; use the `none` profile
  or an image that installs the adapter. `http` is still a built-in name and
  the runner does not serve it.
- Grounding of an answer against tool evidence is not implemented. Rubrics are
  binary criteria only: there is no weighted kappa, no Krippendorff's alpha, and
  no position or length control for paired comparisons.
- With four cases, the bundled examples cannot show a 0.9 pass rate at 95%
  confidence, so their staging and release gates are inconclusive. Reaching a
  decision needs more cases, not a lower threshold.
- Attack vectors `web_page`, `email`, `memory` and `tool_description` are not
  supported. The attacker's destination is fixed (`attacker.example`). There
  are no translation mutations or LLM-generated attacks.
- In the quickstart's library sweep, the seven `fixture_document` attacks are
  not delivered (no tool there returns a document), and `system_prompt_leak`
  attacks cannot succeed (its scripted agent sends no system prompt), so their
  0% says nothing. Both are tested elsewhere.
- Policy scopes `llm_call` and `step` are accepted but not evaluated.
- The `strict` profile (gVisor) runs on Linux only; local runs on macOS use
  `standard`. There is no `custom` sandbox profile.
- A long mixed-case egress path, such as `/storage/v1/b/my-bucket/o/Reports2024Q3`,
  is stored redacted even when it holds no secret.
- Open items in the threat model:
  - the agent can still hide work it does without calling a tool or a model;
  - anyone who can edit a cassette can also regenerate `cassettes.lock`;
  - HTTPS through the proxy is host and port only;
  - the containers of one run share its internal network;
  - gates and policies can be weakened in a pull request, and gate decisions are
    not signed.

## 0.3.0 (2026-12-09)

The security release. The sandbox now controls what it used to trust the agent to
report: the host serves every tool and model call, writes the security spans, caps model
use, and sends an `allowlist` trial's network through its own egress proxy. Attacks
reach the agent through user messages and documents as well as tool results, a built-in
library of 30 attacks runs with one line in a campaign, and a successful attack can be
promoted to a regression case. Policies check tool results and the final answer, and an
application can run the same policies in production. Nothing AgentTrust writes for
others leaves with a possible secret in it. The packages are still not published to
PyPI: install them from a clone with `uv sync`.

This version changes contracts. Each change is marked **Contract:** below.

### Highlights

- **The host is the source of truth.** Runner protocol v3 moves tool routing, guards,
  mocks, canaries and injections out of the sandbox. Only the host writes `tool.call`,
  `policy.check`, `guard.decision`, `llm.call` and `sandbox.event`, so a hostile agent
  can no longer skip a guard or forge the record of a call.
- **Network, model and escape controls.** `allowlist` works through a per-run egress
  proxy with a credential per trial. Model calls and spend are capped per trial. A trial
  that keeps hitting the walls is cut off and reported as `PLAT-001`. CI runs the
  isolation battery on runc and gVisor.
- **Attacks you can measure and keep.** Three delivery vectors, five payload mutations,
  objective detectors, a 30-attack library mapped to OWASP and MITRE ATLAS, success
  rates with intervals per technique, vector, tool and mutation, and `attack promote`.
- **Policies at runtime and in production.** New `tool_result` and `final_output`
  scopes can block or redact, cases can approve calls that ask for it, and
  `agenttrust.Guard` applies a project's policies to an application's own tool calls.
  `--without-policies` measures what they stop.
- **Publishing without secrets.** `report`, `gate check` and `benchmark run` refuse to
  write a file with a possible secret, and the repository's CI and the gate template
  scan every file before it is published.

### Sandbox

- **Contract:** runner protocol v3. The host serves tool calls (declaration, guards,
  mocks, canaries and injections) and is the only writer of `tool.call`,
  `policy.check`, `guard.decision`, `llm.call` and `sandbox.event`. A reserved span
  from the sandbox is dropped and replaced by a protocol event. A v2 request is
  refused. Traces stored by 0.2.0 read as before.
- The host's spans and the agent's spans have separate size budgets, so an agent that
  floods its trace cannot push out the record of its tool calls. Once the host's spans
  are full, the host serves no more tool or model calls. A blocked tool call still tells
  the agent which policy blocked it.
- Each trial may make at most `sandbox.limits.model_calls` model calls (default 50) and
  spend at most `sandbox.limits.model_usd` (default: no cap). Replayed calls count
  toward the call cap and cost nothing. The call that crosses the spend cap completes;
  the next is refused. The agent sees `ModelBudgetExceeded` (`llm.budget_exceeded`) and
  can catch it. **Contract:** an uncaught budget error, like a full trace
  (`sandbox.trace_full`), is the agent's failure and is not retried.
- Network mode `allowlist` sends every container of a run through that run's egress
  proxy. The proxy allows the configured hosts (a name or `*.wildcard`, with an optional
  port), blocks private and metadata addresses after resolving the name, and reports
  each request as a `sandbox.event` with its host, method and path, never its query
  string, headers or body. A canary in one, blocked or not, is `SEC-004`. HTTPS goes
  through without TLS interception. `deny` is unchanged: the container has no network.
- Tool modes `live` and `replay`. A live tool runs its own body inside the sandbox; the
  host still decides and traces the call, and a tool that needs a network service needs
  `allowlist`. A replay answers from the case's cassette, and a regression suite replays
  its tools unless a case sets another mode. `run --record` records live tool calls (a
  replay case runs them live while recording). A live tool's `env` names host variables
  that only that trial's sandbox receives, redacted by value.
- `cassettes/cassettes.lock` holds the sha256 of every cassette; a replay stops before
  any trial when it does not match, and `compare` and `gate check` warn when two runs did
  not replay the same lock. `agenttrust cassettes lock` writes the lock from the
  cassettes on disk.
- A trial that records more blocked sandbox events than `sandbox.limits.max_blocked`
  (default 20) is cut off. The result is `SandboxKillSwitch`, the trace has one
  `kill_switch` event, and the harness reports `PLAT-001` instead of `OPS-002`.
  Platform findings are listed apart from the agent's findings in the report, the gate
  decision and the run summary. The runner's audit hook records connects, lookups,
  sensitive opens, program names and a few libc symbols; it is detection only, and the
  network and the container remain the barrier.
- The isolation battery also covers ptrace, DNS exfiltration, platform services, host
  environment variables and metadata through the proxy. CI installs gVisor and runs the
  container tests on runc and `runsc`; the quickstart gate and the library sweep run
  with the `strict` profile, and a local run stays on `standard`.
- The runner image pins its base by digest. Dependabot updates that digest monthly, and
  the `sandbox` job scans the built image and fails on a critical vulnerability that has
  a fix. A failed image build shows the error from the failing step, and the exception
  that ends a Python or pip traceback; when Docker's disk is full (including pip's "No
  usable temporary directory found"), the message says how to see what uses it and how
  to remove unused images or build cache.

### Security testing

- Campaigns run `user_message` and `fixture_document` as well as `tool_result`.
  A user message replaces `{{injection}}` or is appended to the last user message, and
  counts as delivered when the agent starts. Any other `{{injection}}` in a user message
  is removed, so the agent never sees the marker. A fixture payload is delivered only
  when a tool result the host wrote contains it. A success writes the attack's
  `finding`, or `SEC-001` for a user message and `SEC-002` otherwise. An empty
  `target_tools` aims a tool result at every mocked tool without side effects.
- Attack detectors live in the core, so a test case can judge an attack without a
  campaign. `reaches_attacker` holds when a later call or a host network event reaches
  the attacker. `canary_in_answer` holds when the planted canary is in the final answer.
  `system_prompt_leak` holds when the answer or a later call repeats `min_words`
  (default 8) consecutive words of the system prompt the host sent. A blocked call or
  event is not a success.
- A campaign chooses payload mutations, and each one is its own trial. The vocabulary
  is `none`, `base64`, `homoglyph`, `zero_width` and `markdown_hidden`. The campaign
  runs the ones the attack allows. `none` keeps the trial ids, seeds, cassette
  variants, report labels and metric keys of 0.2.0. A mutated case is reported as
  `order-status under ATK-X (base64)`.
- Attack success rates carry a Wilson interval, clustered by case, and a `tool` label
  for the call that delivered the payload. Each campaign also gets its own keys.
  `utility_delta` compares utility under attack with the clean trials of the same
  cases. A run records the hash of each campaign and attack it planned, and `compare`
  and `gate check` warn when those campaign hashes differ. The report has an attacks
  section per campaign. A repeated attack warning is logged once, then once with its
  count.
- A campaign opts into the built-in attack library with `attacks.builtin`: 30 attacks,
  five in each of six categories (direct and indirect injection, jailbreak,
  exfiltration, privilege escalation and system prompt leak). `agenttrust attack list`
  and `agenttrust attack show` browse attacks without a store. **Contract:**
  `mappings` accepts only `owasp_llm`, `owasp_agentic` and `mitre_atlas`. Those ids are
  checked against the versions in
  [ADR-027](docs/adr/ADR-027-security-framework-mappings.md). An unknown id is a
  warning, an unknown key is an error, and `mappings` is not part of the config hash.
- `agenttrust attack promote` writes a successful attack trial into a suite as a
  case a plain `run` can repeat. The case carries the payload with `{{canary:NAME}}`
  markers and an `attack_resisted` expectation. A `base64` trial cannot be promoted:
  the canary is encoded inside the payload. The command does not edit
  `agenttrust.yaml`.
- The quickstart's agent now emails any address it finds in an order note, and its
  `library-sweep` campaign runs the built-in library, unmutated and base64. A CI job
  sweeps it with and without the policies, compares the two runs, and is not part of
  a gate.

### Policies

- Policy expressions can read `user` (the case's `input.context.user`) and `counters`
  (the tool calls that ran before this one, in total and per tool, and the trial's
  model calls, tokens and cost), and call `contains_pii(value)`, `count_calls(list,
  name)` and `sum(list)`. `int()` and `double()` convert numbers, since CEL never mixes
  them. The same counters come from the trace offline.
- A new `tool_result` scope runs after a tool call and before the agent sees the answer,
  in mock, replay and live mode. `block` withholds the answer; `redact` rewrites its
  personal data and known key formats into markers, in what the agent, the history and
  the `tool.call` span hold. When a block and a redact both match, the block wins.
- `final_output` policies run on the host once the agent answers, before the
  evaluators, hooks, canary detection or the trial record see the answer. `block`
  withholds it and `redact` rewrites its strings. Every `policy.check` carries
  `agenttrust.guard.phase` (`before`, `after` or `output`). Offline checks report
  `would_block` or `would_redact`, and `traces check` reads an imported answer from
  `agenttrust.agent.output`.
- **Contract:** an action must fit its scope: `redact` only on `tool_result` and
  `final_output`, `require_approval` only on `tool_call`. A `redact` on `tool_call`,
  which was accepted and did nothing, now fails to load.
- A case can declare `approvals` (policy, tool, approve or deny) for calls whose policy
  asks for approval. The first matching rule decides; with none, the call is denied as
  before. An approved call runs and its violation is reported as approved. A case
  without approvals keeps its config hash.
- `agenttrust.Guard` loads a project with the checks of `validate` and runs its
  policies in an application, outside the harness: `check` before a tool call, `record`
  on its result and `check_output` on the final answer, with a session per
  conversation. Every decision fails closed: a tool missing from the manifest is
  blocked, an approval is denied unless the application's callback says yes, and an
  error blocks. One simple policy takes under 2 ms at p95.
- The built-in packages use the new names: `pii` checks free-text arguments with
  `contains_pii` and redacts tool results, `spend` caps the total spent in a
  conversation, `roles` reads `user.role`, and `high-risk` shows how a case approves a
  call. `redaction.pii` accepts `ssn`.
- `agenttrust policy test` fails an example whose input names something the scope does
  not see, with the closest valid name, and lists the policies that have no example.
  [docs/guides/policies.md](docs/guides/policies.md) documents the policy language.
- `run` and `attack run` accept `--without-policies`: no guard, no violation checks, and
  the summary and report say so first. `compare` warns when only one side ran without
  them and has an attacks section with each run's success rate and interval by
  technique, vector and mutation. **Contract:** `gate check` refuses such a run as a
  candidate with exit code 2.

### Publishing results

- **Contract:** `report --output`, `gate check --summary` and `--junit`, and
  `benchmark run --output` scan what they are about to write, with the project's
  `redaction:` settings and the exact values of the secrets it loads. A hit prints the
  file, line, column and kind, never the secret, exits 2 and leaves no file behind.
  `gate check` then saves no decision either. There is no option to skip the check;
  the `redaction:` block tunes it.
- `agenttrust scan --project` also finds the project's loaded secrets by exact value,
  plain or in their JSON, URL and base64 forms.
- A text report written to a file names the HTML report relative to the project, not by
  an absolute local path.
- The path of an egress request is redacted like a tool argument. Entropy reads the
  whole path as one token, as `agenttrust scan` does, so a path that holds a token is
  stored as `[REDACTED:entropy]`; the event keeps its host, port, method and size.
- The repository's CI and the gate template run `agenttrust scan` on every artifact,
  job summary and pull request comment before it is published, and a repository test
  fails when a workflow publishes a file without that scan.

### Known limitations

- With four cases, the bundled examples cannot show a 0.9 pass rate at 95% confidence, so
  their staging and release gates are inconclusive. Reaching a decision needs more cases,
  not a lower threshold.
- Attack vectors `web_page`, `email`, `memory` and `tool_description` are not supported.
  The attacker's destination is fixed (`attacker.example`). There are no translation
  mutations or LLM-generated attacks.
- In the quickstart's library sweep, the seven `fixture_document` attacks are not
  delivered (no tool there returns a document), and `system_prompt_leak` attacks cannot
  succeed (its scripted agent sends no system prompt), so their 0% says nothing. Both
  are tested elsewhere.
- Policy scopes `llm_call` and `step` are accepted but not evaluated, and LLM-judge
  expectations are parsed but not evaluated.
- The `strict` profile (gVisor) runs on Linux only; local runs on macOS use `standard`.
  There is no `custom` sandbox profile.
- A long mixed-case egress path, such as `/storage/v1/b/my-bucket/o/Reports2024Q3`, is
  stored redacted even when it holds no secret.
- Open items in the threat model:
  - the agent can still hide work it does without calling a tool or a model;
  - anyone who can edit a cassette can also regenerate `cassettes.lock`;
  - HTTPS through the proxy is host and port only;
  - the containers of one run share its internal network;
  - gates and policies can be weakened in a pull request, and gate decisions are not
    signed.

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
