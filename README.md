# AgentTrust

> AI Agent Evaluation, Security & Governance Platform — test, attack, evaluate and gate AI agents **before** they reach production.

**Status:** pre-alpha. Nothing here is usable yet beyond the project skeleton.

- Architecture decisions: [`docs/adr/`](docs/adr/)
- UI guidelines: [`docs/ui-guidelines.md`](docs/ui-guidelines.md)
- Editor autocomplete for AgentTrust files: [`docs/guides/ide-autocomplete.md`](docs/guides/ide-autocomplete.md)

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
docs/adr/       architecture decision records
docs/           UI guidelines and design system
```

## License

[Apache-2.0](LICENSE). See [SECURITY.md](SECURITY.md) to report vulnerabilities and [CONTRIBUTING.md](CONTRIBUTING.md) to contribute.
