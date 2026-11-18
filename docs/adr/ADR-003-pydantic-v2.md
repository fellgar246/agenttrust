# ADR-003 — Pydantic v2 as the source of models and schemas
- Status: Accepted
- Date: 2026-11-17

## Context
The whole platform shares domain entities and versioned file formats that people write by hand in YAML. We need strict validation with good error messages, JSON Schema for IDE autocompletion, stable serialization for the result store, and typing that works with `mypy --strict`.

## Decision
- **Pydantic v2** is the single source of truth for models; the JSON Schemas in `schemas/` are **generated** from them and CI checks they are up to date.
- A common base `ATModel` with `extra="forbid"`, `frozen=True` and `hide_input_in_errors=True` (error messages must not repeat values that could be secrets).
- Domain entities (`models.domain`) and file models (`models.config`) live in separate namespaces.
- The `pydantic.mypy` plugin is enabled together with the first models.

## Alternatives considered
- **dataclasses / attrs**: no declarative validation and no JSON Schema generation.
- **JSON Schema as the source + code generation**: duplicates tooling and produces worse YAML-oriented error messages.
- **msgspec**: very fast, but its ecosystem and schema generation are less complete.

## Consequences
- (+) Validation, serialization and schemas from a single place.
- (+) Natural integration with FastAPI when the server exists.
- (−) The `loc` of Pydantic errors may change between minor versions; mapping them to YAML lines is isolated in `config/diagnostics.py`.
- (−) `hide_input_in_errors` makes messages less informative; `diagnostics` compensates when the value is not sensitive.

## Related
- [ADR-001](ADR-001-monorepo-uv.md) — Monorepo with `uv` workspaces.
