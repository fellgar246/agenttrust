# ADR-028 — Plugin evaluators and adapters

- Status: Accepted
- Date: 2026-12-11

## Context

Suites validate expectations against a closed set of types. A plugin that brings a new type would not validate, so it would never run. Adapters run inside the agent runner. That process is the host interpreter only for the `none` profile. The published runner image does not install packages the host happens to have.

Provider and redaction-detector plugins already exist and do not declare an API version.

## Decision

- A plugin evaluator is a `plugin` expectation: `evaluator` is the entry point name, and `with` is a JSON object the plugin checks. The suite schema does not interpret `with`.
- A name that is not installed is a configuration error (`CFG-018`), with a suggestion when a close name is installed. A plugin cannot use the name of a built-in expectation.
- The suite hash covers the entry point name and `with`. It does not cover the installed distribution version, because that hash has to be the same on every machine for the same file. The score records the distribution as `<distribution>@<version>`.
- Loading a plugin the suite names happens when the evaluator is created, before the first trial. An exception from `evaluate` leaves that expectation unevaluated. `SystemExit` and `KeyboardInterrupt` propagate.
- `agent.adapter` must be a built-in name or an `agenttrust.adapters` entry point installed where the project is validated. An unknown name is an error. `http` stays a built-in name; the runner still does not serve it.
- The runner loads an adapter plugin from its own process. If the name is not installed there, the error says the runner image does not include host plugins and points at the `none` profile or an image that installs the adapter.
- `AGENTTRUST_PLUGIN_API` is required and must be the integer `1` for evaluators, adapters, attacks and exporters. Provider and redaction-detector plugins that omit it still load, with a warning. A declared value other than `1` is rejected in every group. The attribute lives on the object the entry point loads.
- `agenttrust.attacks` and `agenttrust.exporters` are listed and not called.

## Alternatives considered

- Open the expectation union to unknown types. A typo would look like a missing plugin, and the suite file would no longer say which plugin it needs.
- Put the installed version in the suite hash. The same file would hash differently on two machines, and `compare` would warn about a change the author did not make.
- Require the API attribute on the existing provider and redaction plugins immediately. Packages that already load would stop until they shipped a new release.

## Consequences

- Adding an evaluator does not require a new suite schema type. The plugin's `with` object is its own contract.
- A plugin adapter does not run in the published sandbox image until that image installs it.
- `plugins list` stays safe to run in CI: it does not import plugin code unless `--check` is set.

## Related

- [docs/guides/plugins.md](../guides/plugins.md) shows the entry point, the evaluator and the adapter limit.
- [docs/reference/expectations.md](../reference/expectations.md) lists the `plugin` expectation.
