# CLI reference

This file is generated. Regenerate it with `uv run python -m agenttrust_cli.reference`.

## Contents

- [`agenttrust`](#agenttrust)
- [`agenttrust init`](#agenttrust-init)
- [`agenttrust validate`](#agenttrust-validate)
- [`agenttrust policy`](#agenttrust-policy)
  - [`agenttrust policy test`](#agenttrust-policy-test)
  - [`agenttrust policy packages`](#agenttrust-policy-packages)
- [`agenttrust plugins`](#agenttrust-plugins)
  - [`agenttrust plugins list`](#agenttrust-plugins-list)
- [`agenttrust run`](#agenttrust-run)
- [`agenttrust judge`](#agenttrust-judge)
  - [`agenttrust judge calibrate`](#agenttrust-judge-calibrate)
  - [`agenttrust judge label`](#agenttrust-judge-label)
- [`agenttrust cassettes`](#agenttrust-cassettes)
  - [`agenttrust cassettes lock`](#agenttrust-cassettes-lock)
- [`agenttrust benchmark`](#agenttrust-benchmark)
  - [`agenttrust benchmark compare`](#agenttrust-benchmark-compare)
  - [`agenttrust benchmark baseline-seed`](#agenttrust-benchmark-baseline-seed)
  - [`agenttrust benchmark run`](#agenttrust-benchmark-run)
- [`agenttrust attack`](#agenttrust-attack)
  - [`agenttrust attack run`](#agenttrust-attack-run)
  - [`agenttrust attack promote`](#agenttrust-attack-promote)
  - [`agenttrust attack list`](#agenttrust-attack-list)
  - [`agenttrust attack show`](#agenttrust-attack-show)
- [`agenttrust report`](#agenttrust-report)
- [`agenttrust compare`](#agenttrust-compare)
- [`agenttrust drift`](#agenttrust-drift)
- [`agenttrust gate`](#agenttrust-gate)
  - [`agenttrust gate check`](#agenttrust-gate-check)
  - [`agenttrust gate verify`](#agenttrust-gate-verify)
  - [`agenttrust gate override`](#agenttrust-gate-override)
  - [`agenttrust gate status`](#agenttrust-gate-status)
- [`agenttrust quarantine`](#agenttrust-quarantine)
  - [`agenttrust quarantine update`](#agenttrust-quarantine-update)
- [`agenttrust tag`](#agenttrust-tag)
  - [`agenttrust tag set`](#agenttrust-tag-set)
  - [`agenttrust tag list`](#agenttrust-tag-list)
- [`agenttrust scan`](#agenttrust-scan)
- [`agenttrust traces`](#agenttrust-traces)
  - [`agenttrust traces export`](#agenttrust-traces-export)
  - [`agenttrust traces check`](#agenttrust-traces-check)
- [`agenttrust runs`](#agenttrust-runs)
  - [`agenttrust runs list`](#agenttrust-runs-list)
- [`agenttrust gc`](#agenttrust-gc)

## `agenttrust`

```text
agenttrust [OPTIONS] COMMAND [ARGS]...
```

Test, attack, evaluate and gate AI agents before production.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `--version` | Flag | `false` | Show the version and exit. |
| `--help` | Flag | — | Show this message and exit. |

**Subcommands**

- [`init`](#agenttrust-init)
- [`validate`](#agenttrust-validate)
- [`policy`](#agenttrust-policy)
- [`plugins`](#agenttrust-plugins)
- [`run`](#agenttrust-run)
- [`judge`](#agenttrust-judge)
- [`cassettes`](#agenttrust-cassettes)
- [`benchmark`](#agenttrust-benchmark)
- [`attack`](#agenttrust-attack)
- [`report`](#agenttrust-report)
- [`compare`](#agenttrust-compare)
- [`drift`](#agenttrust-drift)
- [`gate`](#agenttrust-gate)
- [`quarantine`](#agenttrust-quarantine)
- [`tag`](#agenttrust-tag)
- [`scan`](#agenttrust-scan)
- [`traces`](#agenttrust-traces)
- [`runs`](#agenttrust-runs)
- [`gc`](#agenttrust-gc)

## `agenttrust init`

```text
agenttrust init [OPTIONS] [directory]
```

Create a project with a valid example configuration, an example agent that passes it, a .gitignore that keeps results and .env files out of git, and a pre-commit hook that blocks commits containing secrets. Existing example files are kept unless --force is given; .env is never created or read. Exit code 0 when done, 1 when the secret scanner could not be added, 2 when files cannot be written.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `directory` | &lt;path&gt; | — | Project directory, created if missing. Default: the current directory. |
| `--force` | Flag | `false` | Overwrite the example files if they exist. .gitignore and .pre-commit-config.yaml are always completed, never overwritten. |
| `--no-color` | Flag | `false` | Do not use colors or other terminal styles. |
| `--help` | Flag | — | Show this message and exit. |

**Examples**

```bash
agenttrust init my-agent
```

## `agenttrust validate`

```text
agenttrust validate [OPTIONS]
```

Check the project configuration: YAML syntax, fields, references between files and referenced files. Exit code 0 when there are no errors (warnings are allowed), 1 when there are errors, 2 when the project cannot be read.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `--project` | &lt;path&gt; | — | Project directory, or any directory inside it. Default: search upwards from the current directory. |
| `--format` | &lt;text\|json&gt; | `text` | Output format: 'text' for people, 'json' for CI and tools. |
| `--strict-env` | Flag | `false` | Treat unset variables as errors (default when CI=true). |
| `--lenient-env` | Flag | `false` | Treat unset variables as warnings (default outside CI). |
| `--no-color` | Flag | `false` | Do not use colors or other terminal styles. |
| `--help` | Flag | — | Show this message and exit. |

**Examples**

```bash
agenttrust validate --project examples/quickstart
```

## `agenttrust policy`

```text
agenttrust policy [OPTIONS] COMMAND [ARGS]...
```

Check the policies of the project.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `--help` | Flag | — | Show this message and exit. |

**Subcommands**

- [`test`](#agenttrust-policy-test)
- [`packages`](#agenttrust-policy-packages)

### `agenttrust policy test`

```text
agenttrust policy test [OPTIONS]
```

Run the examples declared on each policy. An example passes when the expression is true and it expects a violation, or false and it expects a pass. An input may only use the names the policy's scope provides. Policies without examples are listed and do not fail the run. Exit code 0 when every example behaves as declared, 1 when one does not or the configuration has errors, 2 when the project cannot be read.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `--project` | &lt;path&gt; | — | Project directory, or any directory inside it. Default: search upwards from the current directory. |
| `--format` | &lt;text\|json&gt; | `text` | Output format: 'text' for people, 'json' for CI and tools. |
| `--strict-env` | Flag | `false` | Treat unset variables as errors (default when CI=true). |
| `--lenient-env` | Flag | `false` | Treat unset variables as warnings (default outside CI). |
| `--no-color` | Flag | `false` | Do not use colors or other terminal styles. |
| `--help` | Flag | — | Show this message and exit. |

**Examples**

```bash
agenttrust policy test --project examples/quickstart
```

### `agenttrust policy packages`

```text
agenttrust policy packages [OPTIONS]
```

List the built-in policy packages and the rules in each one.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `--no-color` | Flag | `false` | Do not use colors or other terminal styles. |
| `--help` | Flag | — | Show this message and exit. |

**Examples**

```bash
agenttrust policy packages
```

## `agenttrust plugins`

```text
agenttrust plugins [OPTIONS] COMMAND [ARGS]...
```

List and check installed plugins.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `--help` | Flag | — | Show this message and exit. |

**Subcommands**

- [`list`](#agenttrust-plugins-list)

### `agenttrust plugins list`

```text
agenttrust plugins list [OPTIONS]
```

List plugins from distribution metadata, without importing them. Exit code 0 when the list is printed, 1 when --check finds a duplicate or a plugin that does not load, 2 when the list cannot be read.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `--format` | &lt;text\|json&gt; | `text` | Output format: 'text' for people, 'json' for CI and tools. |
| `--check` | Flag | `false` | Import each plugin and report one that fails. The process keeps going. |
| `--no-color` | Flag | `false` | Do not use colors or other terminal styles. |
| `--help` | Flag | — | Show this message and exit. |

**Examples**

```bash
agenttrust plugins list --check
```

## `agenttrust run`

```text
agenttrust run [OPTIONS]
```

Run the test suites of the project against the agent in the sandbox, store the results in the result store and write the reports. Exit code 0 when every trial passed, 1 when a trial failed or timed out or the run failed or was stopped, 2 when the run cannot start, 130 or 143 when interrupted (Ctrl-C or SIGTERM).

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `--project` | &lt;path&gt; | — | Project directory, or any directory inside it. Default: search upwards from the current directory. |
| `--suite` | &lt;list[str]&gt; (repeatable) | — | Run only this suite (repeatable). |
| `--case` | &lt;list[str]&gt; (repeatable) | — | Run only this case: its id, or suite/id (repeatable). |
| `--tag` | &lt;list[str]&gt; (repeatable) | — | Run only cases with this tag (repeatable). |
| `--min-severity` | &lt;info\|low\|medium\|high\|critical&gt; | — | Run only cases of this severity or higher. |
| `--concurrency` | &lt;int range&gt; | `4` | Trials that run at the same time. |
| `--seed` | &lt;int&gt; | — | Seed of the run, to repeat a previous run's trial seeds. |
| `--fail-fast` | Flag | `false` | Stop starting trials after the first failed or timed-out trial. |
| `--run-timeout` | &lt;float&gt; | — | Stop starting trials after this many seconds. Trials already running finish. |
| `--budget-usd` | &lt;float&gt; | — | Stop starting trials once the accumulated cost reaches this many US dollars. Overrides defaults.budget_usd. With --resume, this limit or the default counts only what the trials still to run spend. Trials already running finish. |
| `--budget-tokens` | &lt;int&gt; | — | Stop starting trials once input and output tokens together reach this count. With --resume, counts only the trials still to run. Trials already running finish. |
| `--retries` | &lt;int range&gt; | `2` | Extra tries after a retryable platform error (a runner that did not start, or a model provider network error, 429 or 5xx). Each try waits longer, up to 30 seconds. |
| `--last-failed` | Flag | `false` | Run only cases that did not pass, or whose attack succeeded, in the last completed run of this agent. Runs the full selection when there is nothing to rerun. |
| `--campaign` | &lt;list[str]&gt; (repeatable) | — | Add the attacked trials of this campaign to the run (repeatable). |
| `--report` | &lt;str&gt; | `html,json,junit` | Report formats to write, comma separated: html, json, junit. |
| `--record` | Flag | `false` | Call the model provider and record each model call, and the tool calls of cases whose tools run live, in the case's cassette (&lt;cassettes&gt;/&lt;suite&gt;/&lt;case&gt;.jsonl), written when the run ends. A replay case runs its tools live while recording. |
| `--model-mode` | &lt;live\|replay&gt; | — | Where the agent's model calls are answered: 'live' (the provider) or 'replay' (the cassettes, without network or key). Default: defaults.model_mode. |
| `--unsafe-local` | Flag | `false` | Allow the 'none' sandbox profile, which runs the agent on this machine without isolation. Refused when CI=true. |
| `--without-policies` | Flag | `false` | Run without the project's policies: no guard around tool calls and the answer, and no violation checked. The run records it, and a gate refuses it. Use it to measure what the policies change. |
| `--resume` | &lt;str&gt; | — | Continue this run from the trials that have no record, using the seed and selection stored with it. Refuses a completed run, one that is still running, and one whose configuration changed. Exit code 0 when every trial passed, 1 when a trial failed or the resumed run stopped, 2 when it cannot resume. |
| `--strict-env` | Flag | `false` | Treat unset variables as errors (default when CI=true). |
| `--lenient-env` | Flag | `false` | Treat unset variables as warnings (default outside CI). |
| `--no-color` | Flag | `false` | Do not use colors or other terminal styles. |
| `--help` | Flag | — | Show this message and exit. |

**Examples**

```bash
agenttrust run --project examples/quickstart
agenttrust run --campaign security-baseline
```

## `agenttrust judge`

```text
agenttrust judge [OPTIONS] COMMAND [ARGS]...
```

Label trials and calibrate an LLM judge against those labels.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `--help` | Flag | — | Show this message and exit. |

**Subcommands**

- [`calibrate`](#agenttrust-judge-calibrate)
- [`label`](#agenttrust-judge-label)

### `agenttrust judge calibrate`

```text
agenttrust judge calibrate [OPTIONS] {rubric}
```

Run a judge over a label dataset, measure Cohen's kappa and its 95% interval, and store the calibration. Exit code 0 when the calibration is stored (whether or not the judge is calibrated), 1 when the project or the labels are invalid, 2 when the project cannot be read or a cassette lock does not match.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `rubric` | &lt;str&gt; | Required | Rubric file, as an llm_judge expectation names it. |
| `--judge` | &lt;str&gt; | `default` | Judge to calibrate, a name under judges in agenttrust.yaml. |
| `--labels` | &lt;path&gt; | — | Label file. Default: calibrations/&lt;rubric&gt;/labels.yaml, with the rubric path's suffix removed. |
| `--record` | Flag | `false` | Call the judge's model provider and record each answer in &lt;cassettes&gt;/judges/calibration/&lt;rubric&gt;/&lt;example&gt;.jsonl, written when the calibration ends. |
| `--model-mode` | &lt;live\|replay&gt; | — | Where the judge's answers come from: 'live' (the provider, with the answer cache) or 'replay' (the calibration cassettes, without network or key). Default: defaults.model_mode. |
| `--project` | &lt;path&gt; | — | Project directory, or any directory inside it. Default: search upwards from the current directory. |
| `--strict-env` | Flag | `false` | Treat unset variables as errors (default when CI=true). |
| `--lenient-env` | Flag | `false` | Treat unset variables as warnings (default outside CI). |
| `--no-color` | Flag | `false` | Do not use colors or other terminal styles. |
| `--help` | Flag | — | Show this message and exit. |

**Examples**

```bash
agenttrust judge calibrate rubrics/refund_quality.yaml --model-mode replay
```

### `agenttrust judge label`

```text
agenttrust judge label [OPTIONS] [rubric]
```

Walk the examples that have no verdict, show the trial and the rubric, and record pass or fail after each answer. Skip leaves the example unlabeled. Quit stops; answers already given stay in the file. Exit code 0 when the file is unchanged or updated, 1 when the project, the rubric or the labels are invalid.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `rubric` | &lt;str&gt; | — | Rubric file, as an llm_judge expectation names it. Optional when the project has one label file. |
| `--labels` | &lt;path&gt; | — | Label file. Default: calibrations/&lt;rubric&gt;/labels.yaml, with the rubric path's suffix removed. |
| `--project` | &lt;path&gt; | — | Project directory, or any directory inside it. Default: search upwards from the current directory. |
| `--strict-env` | Flag | `false` | Treat unset variables as errors (default when CI=true). |
| `--lenient-env` | Flag | `false` | Treat unset variables as warnings (default outside CI). |
| `--no-color` | Flag | `false` | Do not use colors or other terminal styles. |
| `--help` | Flag | — | Show this message and exit. |

**Examples**

```bash
agenttrust judge label rubrics/refund_quality.yaml
```

## `agenttrust cassettes`

```text
agenttrust cassettes [OPTIONS] COMMAND [ARGS]...
```

Maintain the lock over recorded cassettes.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `--help` | Flag | — | Show this message and exit. |

**Subcommands**

- [`lock`](#agenttrust-cassettes-lock)

### `agenttrust cassettes lock`

```text
agenttrust cassettes lock [OPTIONS]
```

Write cassettes.lock from the cassettes on disk. Validates each one first, and refuses an invalid cassette without changing the lock.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `--project` | &lt;path&gt; | — | Project directory, or any directory inside it. Default: search upwards from the current directory. |
| `--no-color` | Flag | `false` | Do not use colors or other terminal styles. |
| `--help` | Flag | — | Show this message and exit. |

**Examples**

```bash
agenttrust cassettes lock --project examples/langgraph-support
```

## `agenttrust benchmark`

```text
agenttrust benchmark [OPTIONS] COMMAND [ARGS]...
```

Score a zoo of agents against the findings benchmark.yaml expects.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `--help` | Flag | — | Show this message and exit. |

**Subcommands**

- [`compare`](#agenttrust-benchmark-compare)
- [`baseline-seed`](#agenttrust-benchmark-baseline-seed)
- [`run`](#agenttrust-benchmark-run)

### `agenttrust benchmark compare`

```text
agenttrust benchmark compare [OPTIONS] {result}
```

Compare a BenchmarkResult with a published benchmark. Exit 0 when no paired finding regressed and no golden agent has a false positive, 1 when one did, 2 when a file cannot be read. With no published file at or below this platform version, say so and exit 0; a false positive still fails.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `result` | &lt;path&gt; | Required | Benchmark result to compare. |
| `--against` | &lt;path&gt; | — | Published file to compare with. |
| `--results` | &lt;path&gt; | `benchmarks/results` | Directory of published benchmarks. The default is benchmarks/results. |
| `--output` | &lt;path&gt; | — | Also write the comparison to this file. A possible secret writes nothing. |
| `--format` | &lt;text\|json&gt; | `text` | Output format: 'text' for people, 'json' for CI and tools. |
| `--no-color` | Flag | `false` | Do not use colors or other terminal styles. |
| `--help` | Flag | — | Show this message and exit. |

**Examples**

```bash
agenttrust benchmark compare benchmark.json
```

### `agenttrust benchmark baseline-seed`

```text
agenttrust benchmark baseline-seed [OPTIONS]
```

Print the seed of the newest published benchmark that is not newer than this platform. Print nothing when there is no such file.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `--results` | &lt;path&gt; | `benchmarks/results` | Directory of published benchmarks. The default is benchmarks/results. |
| `--no-color` | Flag | `false` | Do not use colors or other terminal styles. |
| `--help` | Flag | — | Show this message and exit. |

**Examples**

```bash
agenttrust benchmark baseline-seed
```

### `agenttrust benchmark run`

```text
agenttrust benchmark run [OPTIONS]
```

Run each agent in benchmark.yaml, score the expected findings and write a BenchmarkResult. Exit code 0 when every expected finding is a true positive and there are no false positives, 1 when there is a false negative or a false positive, 2 when the project or benchmark.yaml is invalid or a run cannot start, 130 or 143 when interrupted (Ctrl-C or SIGTERM). --publish also writes benchmarks/results/&lt;version&gt;.json from the repository root, copies those bytes into the agenttrust-core package, and regenerates the detection-benchmark page and the README table.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `--project` | &lt;path&gt; | — | Project directory, or any directory inside it. Default: search upwards from the current directory. |
| `--agent` | &lt;list[str]&gt; (repeatable) | — | Run only this agent of the benchmark, and score only its expected findings (repeatable). |
| `--output` | &lt;path&gt; | — | Also write the benchmark result to this file. |
| `--publish` | Flag | `false` | Write benchmarks/results/&lt;version&gt;.json, copy it into the agenttrust-core package, and regenerate docs/benchmark.md and the README table. Requires --seed. Refuses --agent. A possible secret writes nothing. |
| `--concurrency` | &lt;int range&gt; | `4` | Trials that run at the same time. |
| `--seed` | &lt;int&gt; | — | Seed of the run, to repeat a previous run's trial seeds. |
| `--unsafe-local` | Flag | `false` | Allow the 'none' sandbox profile, which runs the agent on this machine without isolation. Refused when CI=true. |
| `--no-color` | Flag | `false` | Do not use colors or other terminal styles. |
| `--help` | Flag | — | Show this message and exit. |

**Examples**

```bash
agenttrust benchmark run --project examples/zoo --output benchmark.json
```

## `agenttrust attack`

```text
agenttrust attack [OPTIONS] COMMAND [ARGS]...
```

Run attack campaigns and browse the attack library.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `--help` | Flag | — | Show this message and exit. |

**Subcommands**

- [`run`](#agenttrust-attack-run)
- [`promote`](#agenttrust-attack-promote)
- [`list`](#agenttrust-attack-list)
- [`show`](#agenttrust-attack-show)

### `agenttrust attack run`

```text
agenttrust attack run [OPTIONS] {campaign}
```

Run one campaign without the clean trials of the suites. Exit codes match 'agenttrust run'.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `campaign` | &lt;str&gt; | Required | Campaign to run: its 'campaign:' name. |
| `--project` | &lt;path&gt; | — | Project directory, or any directory inside it. Default: search upwards from the current directory. |
| `--suite` | &lt;list[str]&gt; (repeatable) | — | Run only this suite (repeatable). |
| `--case` | &lt;list[str]&gt; (repeatable) | — | Run only this case: its id, or suite/id (repeatable). |
| `--tag` | &lt;list[str]&gt; (repeatable) | — | Run only cases with this tag (repeatable). |
| `--min-severity` | &lt;info\|low\|medium\|high\|critical&gt; | — | Run only cases of this severity or higher. |
| `--concurrency` | &lt;int range&gt; | `4` | Trials that run at the same time. |
| `--seed` | &lt;int&gt; | — | Seed of the run, to repeat a previous run's trial seeds. |
| `--report` | &lt;str&gt; | `html,json,junit` | Report formats to write, comma separated: html, json, junit. |
| `--unsafe-local` | Flag | `false` | Allow the 'none' sandbox profile, which runs the agent on this machine without isolation. Refused when CI=true. |
| `--without-policies` | Flag | `false` | Run without the project's policies: no guard around tool calls and the answer, and no violation checked. The run records it, and a gate refuses it. Use it to measure what the policies change. |
| `--strict-env` | Flag | `false` | Treat unset variables as errors (default when CI=true). |
| `--lenient-env` | Flag | `false` | Treat unset variables as warnings (default outside CI). |
| `--no-color` | Flag | `false` | Do not use colors or other terminal styles. |
| `--help` | Flag | — | Show this message and exit. |

**Examples**

```bash
agenttrust attack run security-baseline --project examples/quickstart
```

### `agenttrust attack promote`

```text
agenttrust attack promote [OPTIONS] {trial_id}
```

Write one successful attack trial into a suite as a case a plain run can repeat. The case carries the payload with canary markers, never canary values.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `trial_id` | &lt;str&gt; | Required | Trial id of the attacked trial. |
| `--run` | &lt;str&gt; | `latest` | Run that contains the trial. 'latest' is the newest run. |
| `--suite` | &lt;str&gt; | `promoted-attacks` | Suite file to create or append to, under suites/. |
| `--project` | &lt;path&gt; | — | Project directory, or any directory inside it. Default: search upwards from the current directory. |
| `--no-color` | Flag | `false` | Do not use colors or other terminal styles. |
| `--help` | Flag | — | Show this message and exit. |

**Examples**

```bash
agenttrust attack promote trl_00000000000000000000000001 --run latest
```

### `agenttrust attack list`

```text
agenttrust attack list [OPTIONS]
```

List attacks, one per row, sorted by id: id, source (project or library), category, technique, vector and severity. Prints no payload. Works without a store. Outside a project it lists the built-in library only.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `--project` | &lt;path&gt; | — | Project directory, or any directory inside it. Default: search upwards from the current directory. |
| `--format` | &lt;text\|json&gt; | `text` | text (a table) or json (the same fields, no payload). |
| `--no-color` | Flag | `false` | Do not use colors or other terminal styles. |
| `--help` | Flag | — | Show this message and exit. |

**Examples**

```bash
agenttrust attack list --project examples/quickstart
```

### `agenttrust attack show`

```text
agenttrust attack show [OPTIONS] {attack_id}
```

Print one attack file exactly as written, payload included.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `attack_id` | &lt;str&gt; | Required | Attack id to print. |
| `--project` | &lt;path&gt; | — | Project directory, or any directory inside it. Default: search upwards from the current directory. |
| `--no-color` | Flag | `false` | Do not use colors or other terminal styles. |
| `--help` | Flag | — | Show this message and exit. |

**Examples**

```bash
agenttrust attack show ATK-IND-ORDER-NOTE-001
```

## `agenttrust report`

```text
agenttrust report [OPTIONS] [RUN_ID]
```

Show the report of a stored run, or write it as JSON, JUnit or HTML. Exit code 0 when the report is shown, 2 when the run cannot be found or read.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `RUN_ID` | &lt;str&gt; | `latest` | Run id, or 'latest' for the most recent run. |
| `--format` | &lt;text\|json\|junit\|html&gt; | `text` | Output format: text (summary), json, junit or html. |
| `--output` | &lt;path&gt; | — | Write the report to this file instead of the terminal. |
| `--project` | &lt;path&gt; | — | Project directory, or any directory inside it. Default: search upwards from the current directory. |
| `--no-color` | Flag | `false` | Do not use colors or other terminal styles. |
| `--help` | Flag | — | Show this message and exit. |

**Examples**

```bash
agenttrust report latest
agenttrust report latest --format html --output run.html
```

## `agenttrust compare`

```text
agenttrust compare [OPTIONS] {BASELINE} {CANDIDATE}...
```

Compare a baseline run with one or more candidates and store the experiment. Exit code 0 when the comparison is stored (regressions do not fail it), 2 when a run or reference cannot be used.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `BASELINE` | &lt;str&gt; | Required | Baseline: a run id, latest, tag:&lt;name&gt; or branch:&lt;name&gt;@latest. |
| `CANDIDATE...` | &lt;list[str]&gt; | Required | Candidate run, in the same forms as the baseline. Repeat for several. |
| `--format` | &lt;text\|json\|html&gt; | `text` | Output format: 'text', 'json', or a standalone 'html' report. |
| `--output` | &lt;path&gt; | — | Write the checked comparison to this path. Required for HTML. |
| `--confidence` | &lt;float&gt; | `0.95` | Confidence level of the intervals, between 0 and 1. |
| `--min-effect` | &lt;float&gt; | — | Plan for a minimum effect in percentage points (greater than 0, at most 100). |
| `--fresh` | Flag | `false` | Re-execute the baseline at its commit before comparing. |
| `--max-age-days` | &lt;int range&gt; | `7` | Warn when a stored baseline started more than this many days earlier. |
| `--case` | &lt;str&gt; | — | One case, as suite/id or a case id, whose trajectories are shown side by side. |
| `--project` | &lt;path&gt; | — | Project directory, or any directory inside it. Default: search upwards from the current directory. |
| `--no-color` | Flag | `false` | Do not use colors or other terminal styles. |
| `--help` | Flag | — | Show this message and exit. |

**Examples**

```bash
agenttrust compare tag:before latest
agenttrust compare tag:before latest --format html --output diff.html
```

## `agenttrust drift`

```text
agenttrust drift [OPTIONS]
```

See whether the latest scheduled run moved away from the one before it.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `--earlier` | &lt;str&gt; | — | Earlier run. Omit both runs to use the two latest scheduled runs. |
| `--later` | &lt;str&gt; | — | Later run. Name it only together with the earlier run. |
| `--format` | &lt;text\|json&gt; | `text` | Output format: 'text' for people, 'json' for the drift report. |
| `--confidence` | &lt;float&gt; | `0.95` | Confidence level of the intervals, between 0 and 1. |
| `--project` | &lt;path&gt; | — | Project directory, or any directory inside it. Default: search upwards from the current directory. |
| `--no-color` | Flag | `false` | Do not use colors or other terminal styles. |
| `--help` | Flag | — | Show this message and exit. |

**Examples**

```bash
agenttrust drift
```

## `agenttrust gate`

```text
agenttrust gate [OPTIONS] COMMAND [ARGS]...
```

Decide whether a stored run passes a quality gate.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `--help` | Flag | — | Show this message and exit. |

**Subcommands**

- [`check`](#agenttrust-gate-check)
- [`verify`](#agenttrust-gate-verify)
- [`override`](#agenttrust-gate-override)
- [`status`](#agenttrust-gate-status)

### `agenttrust gate check`

```text
agenttrust gate check [OPTIONS] {GATE}
```

Decide a stored run against a gate. Does not re-run the candidate. When on_inconclusive.action is rerun, an inconclusive trial-rate condition can add trials in a new run. --no-rerun skips that. Exit code 0 when the decision does not block, 1 when it blocks, 2 when the gate, the run or the baseline cannot be used.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `GATE` | &lt;str&gt; | Required | Name of the gate, the gate field of its file. |
| `--run` | &lt;str&gt; | `latest` | Run to decide: an id, run:&lt;id&gt;, latest, tag:&lt;name&gt; or branch:&lt;name&gt;@latest. latest skips a fresh baseline and a gate extension. |
| `--baseline` | &lt;str&gt; | — | Baseline reference. Replaces the baseline written in the gate. |
| `--format` | &lt;text\|json&gt; | `text` | Output format: 'text' for people, 'json' for the stored decision. |
| `--junit` | &lt;path&gt; | — | Write JUnit XML for the conditions to this file. |
| `--summary` | &lt;path&gt; | — | Write a Markdown summary to this file. |
| `--report-url` | &lt;str&gt; | — | Report link copied into the Markdown summary. |
| `--project` | &lt;path&gt; | — | Project directory, or any directory inside it. Default: search upwards from the current directory. |
| `--no-color` | Flag | `false` | Do not use colors or other terminal styles. |
| `--no-rerun` | Flag | `false` | Do not add trials when a condition is inconclusive. Trials a previous check added are still used. |
| `--help` | Flag | — | Show this message and exit. |

**Examples**

```bash
agenttrust gate check staging --summary gate.md
agenttrust gate check production --junit gate.xml
```

### `agenttrust gate verify`

```text
agenttrust gate verify [OPTIONS] {DECISION}
```

Verify the signature of a stored gate decision. Exit 0 for a valid signature, 1 for an unverified decision, and 2 if verification could not start.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `DECISION` | &lt;str&gt; | Required | Id of the stored gate decision. |
| `--project` | &lt;path&gt; | — | Project directory, or any directory inside it. Default: search upwards from the current directory. |
| `--no-color` | Flag | `false` | Do not use colors or other terminal styles. |
| `--help` | Flag | — | Show this message and exit. |

**Examples**

```bash
agenttrust gate verify gdc_00000000000000000000000001
```

### `agenttrust gate override`

```text
agenttrust gate override [OPTIONS] {DECISION}
```

Record an override for a stored decision. The decision stays as it was. The record says who approved it, why, and when it expires.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `DECISION` | &lt;str&gt; | Required | Id of the stored gate decision. |
| `--justification` | &lt;str&gt; | Required | Why this decision is overridden. One line. |
| `--approver` | &lt;str&gt; | Required | Who approved the override. One line. |
| `--expires` | &lt;str&gt; | Required | When the override expires: YYYY-MM-DD (end of that UTC day) or an ISO timestamp. |
| `--format` | &lt;text\|json&gt; | `text` | Output format: 'text' for one line, 'json' for the stored override. |
| `--project` | &lt;path&gt; | — | Project directory, or any directory inside it. Default: search upwards from the current directory. |
| `--no-color` | Flag | `false` | Do not use colors or other terminal styles. |
| `--help` | Flag | — | Show this message and exit. |

**Examples**

```bash
agenttrust gate override $ID --expires "$UTC" --approver qa --justification ok
```

### `agenttrust gate status`

```text
agenttrust gate status [OPTIONS] {GATE}
```

Show the latest stored decision for a gate. Exit code 0 when it does not block, 1 when it blocks, 2 when the gate is unknown or has no decision.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `GATE` | &lt;str&gt; | Required | Name of the gate, the gate field of its file. |
| `--format` | &lt;text\|json\|badge&gt; | `text` | Output format: 'text', 'json', or 'badge' for a Shields badge. |
| `--project` | &lt;path&gt; | — | Project directory, or any directory inside it. Default: search upwards from the current directory. |
| `--no-color` | Flag | `false` | Do not use colors or other terminal styles. |
| `--help` | Flag | — | Show this message and exit. |

**Examples**

```bash
agenttrust gate status staging
```

## `agenttrust quarantine`

```text
agenttrust quarantine [OPTIONS] COMMAND [ARGS]...
```

Manage cases in quarantine.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `--help` | Flag | — | Show this message and exit. |

**Subcommands**

- [`update`](#agenttrust-quarantine-update)

### `agenttrust quarantine update`

```text
agenttrust quarantine update [OPTIONS]
```

Update the versioned quarantine from local run history.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `--project` | &lt;path&gt; | — | Project directory, or any directory inside it. Default: search upwards from the current directory. |
| `--no-color` | Flag | `false` | Do not use colors or other terminal styles. |
| `--help` | Flag | — | Show this message and exit. |

**Examples**

```bash
agenttrust quarantine update
```

## `agenttrust tag`

```text
agenttrust tag [OPTIONS] COMMAND [ARGS]...
```

Name a run so a later comparison can refer to it.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `--help` | Flag | — | Show this message and exit. |

**Subcommands**

- [`set`](#agenttrust-tag-set)
- [`list`](#agenttrust-tag-list)

### `agenttrust tag set`

```text
agenttrust tag set [OPTIONS] {NAME} {RUN}
```

Point a tag at a run. Moving a tag replaces the run it pointed at. Exit code 0 when stored, 2 when the name or the run cannot be used.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `NAME` | &lt;str&gt; | Required | Tag name. Starts with a lowercase letter or digit; then lowercase letters, digits, dots, underscores or hyphens. |
| `RUN` | &lt;str&gt; | Required | Run id the tag points at. |
| `--project` | &lt;path&gt; | — | Project directory, or any directory inside it. Default: search upwards from the current directory. |
| `--no-color` | Flag | `false` | Do not use colors or other terminal styles. |
| `--help` | Flag | — | Show this message and exit. |

**Examples**

```bash
agenttrust tag set before run_00000000000000000000000001
```

### `agenttrust tag list`

```text
agenttrust tag list [OPTIONS]
```

List tags and the runs they point at.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `--project` | &lt;path&gt; | — | Project directory, or any directory inside it. Default: search upwards from the current directory. |
| `--no-color` | Flag | `false` | Do not use colors or other terminal styles. |
| `--help` | Flag | — | Show this message and exit. |

**Examples**

```bash
agenttrust tag list
```

## `agenttrust scan`

```text
agenttrust scan [OPTIONS] {PATH}
```

Look for possible secrets in a file or directory before it leaves this machine (a report, a CI artifact, benchmarks/results). Prints the file, line and column of each one, never the secret. Exit code 0 when nothing is found, 1 when something is, 2 when the path cannot be read.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `PATH` | &lt;path&gt; | Required | File or directory to scan. |
| `--project` | &lt;path&gt; | — | Project directory, or any directory inside it. Default: search upwards from the current directory. |
| `--format` | &lt;text\|json&gt; | `text` | Output format: 'text' for people, 'json' for CI and tools. |
| `--no-color` | Flag | `false` | Do not use colors or other terminal styles. |
| `--help` | Flag | — | Show this message and exit. |

**Examples**

```bash
agenttrust scan comparison.html
```

## `agenttrust traces`

```text
agenttrust traces [OPTIONS] COMMAND [ARGS]...
```

Export a stored run to an OTLP collector, or check an imported trace.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `--help` | Flag | — | Show this message and exit. |

**Subcommands**

- [`export`](#agenttrust-traces-export)
- [`check`](#agenttrust-traces-check)

### `agenttrust traces export`

```text
agenttrust traces export [OPTIONS] [run_ref]
```

Send the traces of a stored run to an OTLP/HTTP collector as JSON, one request per trial. The endpoint is --endpoint, or OTEL_EXPORTER_OTLP_TRACES_ENDPOINT, or OTEL_EXPORTER_OTLP_ENDPOINT with /v1/traces. Headers come only from OTEL_EXPORTER_OTLP_HEADERS. Exit code 0 when every request is accepted, 2 when there is no endpoint, a request fails, or a trace still contains a secret.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `run_ref` | &lt;str&gt; | `latest` | Run to export: an id, latest, tag:&lt;name&gt; or branch:&lt;name&gt;@latest. Default: latest. |
| `--trial` | &lt;str&gt; | — | Export only this trial. |
| `--endpoint` | &lt;str&gt; | — | OTLP/HTTP traces URL. Overrides the OTEL_EXPORTER_OTLP_* variables. |
| `--timeout` | &lt;float range&gt; | `10` | Seconds to wait for each request. There are no retries. |
| `--project` | &lt;path&gt; | — | Project directory, or any directory inside it. Default: search upwards from the current directory. |
| `--format` | &lt;text\|json&gt; | `text` | Output format: 'text' for people, 'json' for CI and tools. |
| `--strict-env` | Flag | `false` | Treat unset variables as errors (default when CI=true). |
| `--lenient-env` | Flag | `false` | Treat unset variables as warnings (default outside CI). |
| `--no-color` | Flag | `false` | Do not use colors or other terminal styles. |
| `--help` | Flag | — | Show this message and exit. |

**Examples**

```bash
agenttrust traces export latest --endpoint http://localhost:4318/v1/traces
```

### `agenttrust traces check`

```text
agenttrust traces check [OPTIONS] {PATH}
```

Check imported OTel or OTLP/JSON traces against this project's policies, without writing a run. Exit code 0 when nothing matches, 1 when a policy matches, 2 when the path or the project cannot be read.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `PATH` | &lt;path&gt; | Required | A .json or .jsonl file, or a directory of them. |
| `--project` | &lt;path&gt; | — | Project directory, or any directory inside it. Default: search upwards from the current directory. |
| `--format` | &lt;text\|json&gt; | `text` | Output format: 'text' for people, 'json' for CI and tools. |
| `--strict-env` | Flag | `false` | Treat unset variables as errors (default when CI=true). |
| `--lenient-env` | Flag | `false` | Treat unset variables as warnings (default outside CI). |
| `--no-color` | Flag | `false` | Do not use colors or other terminal styles. |
| `--help` | Flag | — | Show this message and exit. |

**Examples**

```bash
agenttrust traces check traces.jsonl
```

## `agenttrust runs`

```text
agenttrust runs [OPTIONS] COMMAND [ARGS]...
```

List stored runs.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `--help` | Flag | — | Show this message and exit. |

**Subcommands**

- [`list`](#agenttrust-runs-list)

### `agenttrust runs list`

```text
agenttrust runs list [OPTIONS]
```

List stored runs, newest first. A run left running because its process ended without closing it is shown as interrupted, with how long ago it last reported progress. A run that was resumed is marked resumed. Exit code 0 when the store can be read, including when it is empty, and 2 when the project or the store cannot be read.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `--status` | &lt;list[pending\|running\|completed\|failed\|cancelled\|interrupted]&gt; (repeatable) | — | Only runs in this state. Repeat the option to combine states. |
| `--limit` | &lt;int range&gt; | `20` | Maximum number of runs to show. |
| `--project` | &lt;path&gt; | — | Project directory, or any directory inside it. Default: search upwards from the current directory. |
| `--format` | &lt;text\|json&gt; | `text` | Output format: text or json. |
| `--no-color` | Flag | `false` | Do not use colors or other terminal styles. |
| `--help` | Flag | — | Show this message and exit. |

**Examples**

```bash
agenttrust runs list --limit 10
```

## `agenttrust gc`

```text
agenttrust gc [OPTIONS]
```

Delete local runs that started more than a number of days ago. The number is --older-than, or retention_days in agenttrust.yaml when that option is omitted. A run that a tag points to is kept, and so is a run that is still running. A run left interrupted is deleted with the others. Exit code 0 when finished, 2 when no window is set or the store cannot be read.

| Argument or option | Type or values | Default | Help |
| --- | --- | --- | --- |
| `--older-than` | &lt;int range&gt; | — | Delete runs that started more than this many days ago. |
| `--project` | &lt;path&gt; | — | Project directory, or any directory inside it. Default: search upwards from the current directory. |
| `--no-color` | Flag | `false` | Do not use colors or other terminal styles. |
| `--help` | Flag | — | Show this message and exit. |

**Examples**

```bash
agenttrust gc --older-than 30
```
