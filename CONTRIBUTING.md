# Contributing to AgentTrust

## Workflow

1. One change = one coherent pull request, reviewable in under ~400 lines of diff, with tests.
2. Changes to a file format contract (`agenttrust.yaml`, suites, policies, gates, stored results)
   or to an architectural decision require a new or updated ADR in [`docs/adr/`](docs/adr/).
3. User-facing text (CLI output, error messages, reports) and all code, comments and docs are
   written in English.

## Local setup

```bash
uv sync
uv run pre-commit install   # ruff, mypy, import-linter and gitleaks on every commit
uv run ruff check . && uv run ruff format --check .
uv run mypy
uv run pytest
uv run pytest -m integration   # slower checks that need git and pre-commit
uv run pytest -m docker        # the sandbox container, with a running Docker daemon
uv run pytest -m slow tests/e2e   # end-to-end sweeps of a minute or more
```

CI runs those container tests with runc and gVisor, and the quickstart gate with `strict`.
On Linux, install gVisor and run `sudo runsc install` so `pytest -m docker` includes the
`strict` cases. Without `runsc` they are skipped.

The JSON Schemas in [`schemas/`](schemas/) are generated from the models. After changing a
model, regenerate and commit them; CI and the pre-commit hook fail if they are out of date:

```bash
uv run python -m agenttrust_core.schemas export
```

## Definition of Done

- [ ] Implements the intended change and nothing out of scope.
- [ ] New or changed behavior is covered by tests.
- [ ] Lint, type-check and the full test suite pass.
- [ ] Coverage does not decrease; critical modules ≥ 90%.
- [ ] Docs updated (and the JSON Schema if a file format changed).
- [ ] ADR added or updated if a file format contract or an architectural decision changed.
- [ ] No secrets in code, logs or fixtures (synthetic data only, `AT-CANARY-` canaries).
- [ ] Example in `examples/` updated if the user experience changes.

## License

By contributing you agree that your contributions are licensed under [Apache-2.0](LICENSE).
