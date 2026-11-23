# AgentTrust

> AI Agent Evaluation, Security & Governance Platform — test, attack, evaluate and gate AI agents **before** they reach production.

**Status:** pre-alpha. Projects can be created and validated; running tests against an
agent is not available yet.

- Example project: [`examples/quickstart/`](examples/quickstart/)
- Architecture decisions: [`docs/adr/`](docs/adr/)
- UI guidelines: [`docs/ui-guidelines.md`](docs/ui-guidelines.md)
- Editor autocomplete for AgentTrust files: [`docs/guides/ide-autocomplete.md`](docs/guides/ide-autocomplete.md)

## Create a project

```bash
uv run agenttrust init my-agent
```

`init` writes a small, valid example project (`agenttrust.yaml`, a suite, a policy set, a
gate and `.env.example`) and makes it safe to commit:

- `.gitignore` ignores the result store (`.agenttrust/`) and `.env` files; an existing
  `.gitignore` keeps all its lines and only gets the missing rules.
- `.pre-commit-config.yaml` runs the gitleaks secret scanner, pinned by commit SHA; run
  `pre-commit install` once and commits that contain a key are rejected.
- Editor schemas are generated in `.agenttrust-schemas/`, and each YAML file points to its
  schema, so editors autocomplete fields out of the box.

Existing example files are kept unless `--force` is given; `.env` is never created or read.

## Validate a project

An AgentTrust project is a directory with an `agenttrust.yaml` manifest and the suites,
policies, gates and campaigns it lists. `agenttrust validate` checks all of them in one
pass, YAML syntax, fields, references between files and referenced files, and reports
every problem like a compiler:

```bash
uv run agenttrust validate --project examples/quickstart
```

With `sandbox:` misspelled as `sandbx:` in `agenttrust.yaml`, the output is:

```
examples/quickstart/agenttrust.yaml:31:1: error[CFG-003] unknown field 'sandbx' at top level
  hint: did you mean 'sandbox'?

1 error, 0 warnings in 4 files
```

- Exit code `0` when there are no errors (warnings are allowed), `1` when there are
  errors, `2` when the project cannot be found or read.
- `--format json` prints a report for CI; its JSON Schema is
  [`schemas/domain/validate-report.v1.schema.json`](schemas/domain/validate-report.v1.schema.json).
- `${VAR}` references in `agenttrust.yaml` are read from the environment, then from a
  `.env` file in the project root, then from their `${VAR:-default}`. An unset variable
  without a default is a warning locally and an error when `CI=true`; force either
  behavior with `--strict-env` or `--lenient-env`.
- Secrets (`${secret:NAME}`, names such as `*_API_KEY` or `*_TOKEN`, and values that look
  like credentials) are kept in memory only: they never reach results, logs or messages.
  A literal key written in `agenttrust.yaml` is reported as warning `CFG-W04`.
- Without `--project`, the manifest is searched from the current directory upwards.

## Development

Requirements: [uv](https://docs.astral.sh/uv/) and Python 3.12 or 3.13.

```bash
uv sync                      # create .venv with all workspace packages + dev tools
uv run ruff check .          # lint
uv run ruff format --check . # formatting
uv run mypy                  # type-check (strict)
uv run pytest                # tests
uv run agenttrust --help     # CLI
```

## Repository layout

```
packages/core   agenttrust-core  — models, config loading, result store
packages/cli    agenttrust-cli   — the `agenttrust` command
schemas/        JSON Schemas generated from the models (do not edit by hand)
examples/       example projects (start with examples/quickstart)
docs/adr/       architecture decision records
docs/           UI guidelines and design system
```

## License

[Apache-2.0](LICENSE). See [SECURITY.md](SECURITY.md) to report vulnerabilities and [CONTRIBUTING.md](CONTRIBUTING.md) to contribute.
