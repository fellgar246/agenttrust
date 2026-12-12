# Plugins

A plugin is a Python package installed in the same environment as AgentTrust. It
publishes an entry point. AgentTrust finds it from the package metadata. Listing
plugins does not import them. Importing happens when a command actually uses one,
and a plugin that fails to import is reported without stopping the process.

## Groups

| Group | What this version does with it |
| --- | --- |
| `agenttrust.evaluators` | Runs the evaluator a suite names |
| `agenttrust.adapters` | Accepts the name as `agent.adapter`, and runs it when the process has the package |
| `agenttrust.providers` | Applies an `integrations` block. This group already existed |
| `agenttrust.redaction_detectors` | Finds secrets a project names under `redaction.detectors`. This group already existed |
| `agenttrust.attacks` | Listed only |
| `agenttrust.exporters` | Listed only |

## Declare one

In the plugin's `pyproject.toml`:

```toml
[project.entry-points."agenttrust.evaluators"]
checks-refund = "my_checks:RefundCheck"
```

The name (`checks-refund`) is what a suite or a manifest uses. The value is
`module:object`. The object is a class, a function, or an instance.

Set `AGENTTRUST_PLUGIN_API = 1` on that object. For a class, put it on the class.
For a function, put it on the function. A new group refuses to load an object that
does not declare `1`, or that declares something else. `True` is not accepted.

The provider and redaction-detector groups still load an object that omits the
attribute, and log a warning. If the attribute is present and is not `1`, those
groups reject it too. Two packages that publish the same name are an error, and
the message names both distributions.

## An evaluator

A suite names the entry point. The `with` object is yours. The suite schema does
not interpret it.

```yaml
expectations:
  - type: plugin
    evaluator: checks-refund
    with:
      marker: paid
```

```python
from agenttrust_core.evaluators import EvaluatorKind, Verdict


class RefundCheck:
    AGENTTRUST_PLUGIN_API = 1
    id = "example.checks-refund"
    kind = EvaluatorKind.DETERMINISTIC

    def validate(self, payload: dict) -> None:
        if payload.get("marker") != "paid":
            raise ValueError("marker must be paid")

    def evaluate(self, expectation, view) -> Verdict:
        return Verdict(passed=expectation.payload.get("marker") == "paid", reason="checked")
```

`validate` runs when the evaluator is created, before the first trial. If it
raises, or the module fails to import, the run stops. `evaluate` receives the
expectation and the trial view. If it raises `Exception`, that expectation is
left unevaluated: it does not pass and it does not fail the trial. `SystemExit`
and `KeyboardInterrupt` are not caught.

The score's `evaluator_id` is the `id` you set, or `agenttrust.evaluators.<name>`
when you do not set one. `evaluator_version` is `<distribution>@<version>`, taken
from the package metadata. The suite hash covers the entry point name and `with`.
It does not cover the installed version, so the same suite file hashes the same
way on every machine. The score is what says which build evaluated the trial.

A plugin cannot take the name of a built-in expectation such as `tool_called`.
An unknown name is configuration error `CFG-018`.

A finding the plugin returns uses a taxonomy code, such as `TOOL-003`, or a plugin
code of the form `X-VENDOR-001`. A plugin code sets its `category` on the
`FindingDraft`; a taxonomy code takes it from its prefix. Any other code, a plugin
code with no category, or a category that does not match the prefix leaves the
expectation unevaluated, with the reason on the score.

## An adapter

`agent.adapter` must be `python`, `http`, `langgraph`, or the name of an
`agenttrust.adapters` entry point installed in the environment that validates the
project. Anything else is an error.

`http` remains a built-in name because manifests already use it, and the manifest
requires `endpoint` for it. The runner does not serve it yet. A request that asks
for it fails in the runner with "not available in this runner".

A plugin adapter is a callable, or a class with `adapt(target)`. `target` is the
object named by `agent.entrypoint`. `adapt` returns the `run(inp, ctx)` callable.
It declares `AGENTTRUST_PLUGIN_API = 1`.

The runner looks for that entry point in its own process. The published runner
image installs the core, the sandbox and the SDK. It does not install a plugin
that is only present on the host. With the `none` profile the runner is the host
interpreter, so it sees the plugin. Inside the sandbox the adapter is missing, and
the error says to use the `none` profile or an image that installs the adapter.

## List them

```bash
uv run agenttrust plugins list
uv run agenttrust plugins list --format json
uv run agenttrust plugins list --check
```

Without `--check` the command reads names, distributions, versions and entry point
values, and does not import the modules. A group this version does not call is
marked "listed, not used in this version".

`--check` imports every plugin. A duplicate or a plugin that fails to load is
reported, and the command continues with the rest. Exit codes:

- `0`, the list was printed and `--check` found nothing wrong
- `1`, `--check` found a duplicate or a plugin that does not load
- `2`, the list could not be read
