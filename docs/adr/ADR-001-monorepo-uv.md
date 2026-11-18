# ADR-001 — Monorepo with `uv` workspaces
- Status: Accepted
- Date: 2026-11-17

## Context
AgentTrust consists of several Python packages that share contracts (Pydantic models and versioned file formats): `agenttrust-core`, `agenttrust-cli` and, later, `agenttrust` (SDK), `agenttrust-sandbox`, `agenttrust-adversarial` and `agenttrust-aws`. A contract change usually touches several packages at once. The project is maintained by a single person with limited weekly time, so operational friction matters more than team independence.

## Decision
- A single repository with a **`uv` workspace**: the root (`agenttrust-workspace`, not published, `package = false`) declares `members = ["packages/*"]` and depends on the workspace packages so that `uv sync` installs all of them in editable mode.
- One `uv.lock` for the whole repository, with hashes.
- `src/` layout in every package and `hatchling` as the build backend.
- Quality configuration (ruff, mypy strict, pytest, coverage) lives in the root `pyproject.toml`.
- Supported Python versions: 3.12 and 3.13.
- The web UI, when it exists, will use `pnpm` inside the same repository.

## Alternatives considered
- **Polyrepo**: independent versioning, but non-atomic contract changes and duplicated CI.
- **Poetry / PDM**: workspace support less mature or slower than `uv` at decision time.
- **Virtual root without `[project]`**: `uv sync` does not install the members by default (it needs `--all-packages`); a non-published root project is preferred.

## Consequences
- (+) Atomic cross-package changes; a single lockfile; one-step installation.
- (+) `uv` is fast in CI and also manages Python versions.
- (−) All packages share dependency versions (they cannot diverge).
- (risk) `uv` evolves quickly; the minimum version is pinned in CI and reviewed periodically.

## Related
- [ADR-003](ADR-003-pydantic-v2.md) — Pydantic v2 as the source of models and schemas.
