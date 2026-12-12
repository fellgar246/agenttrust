# Limits of this report

Every report ends with what it cannot claim. The HTML page has the section
`Limits of this report`. The JSON report carries the same facts on `limits`.
JUnit writes them as properties of each `testsuite` (`agenttrust.limits.*`).
The JUnit schema only allows properties there, so a file with several suites
repeats them. The terminal summary prints the same lines after the
warnings.

`limits.complete` is true when the report computed the fields. A report stored
before that leaves it false and may only have `notes`. Those notes are still
shown. New fields have defaults, so an older `run-report.v1` file still loads.

## What "evaluated" means

A taxonomy category is evaluated when this run could raise one of its codes.

- A run with no trials evaluated none of them.
- Any trial can raise `OPS-001` (timeout), `OPS-002` (the agent errored),
  `OPS-003` (the model spend cap), `RSN-008` (the model call cap) and `PLAT-001`
  (the sandbox cut the trial off). `RSN`, `OPS` and `PLAT` are therefore
  evaluated whenever a trial ran.
- An enabled built-in detector adds its code: `RSN-003`, `RSN-006`, `TOOL-002`,
  `TOOL-005`, `TOOL-006`. A detector with no entry in `evaluators.detectors` is
  on. When the project configuration was not loaded, all five are assumed on,
  and the report says so.
- An expectation on a case that ran adds a code when it fails: `tool_called`
  (`TOOL-003`), `tool_order` and `requires_before` (`TOOL-007`), `max_tool_calls`
  (`TOOL-008`), `no_repeated_calls` (`RSN-004`), `max_steps` (`RSN-008`),
  `max_cost_usd` (`OPS-003`), `max_tokens` (`OPS-004`), `max_latency_ms`
  (`OPS-005`). Other expectation types, including `tool_not_called`, the output
  checks and `llm_judge`, raise no taxonomy code.
- A trial that belongs to a campaign can raise that campaign's `SEC` codes.
- A case that ran with a `{{canary:NAME}}` marker in a mock, a message or a text
  fixture evaluates `SEC`: the harness raises `SEC-004` when that canary leaks.
  A run with neither a campaign nor a planted canary did not evaluate `SEC`.
- A finding already stored on the run counts its category as evaluated.

## Tool mode

The mode is `mock`, `replay` or `live` when every case that ran used that mode.
A case's own `tools.mode` wins. Otherwise a regression suite uses `replay`, and
any other suite uses `defaults.tool_mode`. When cases ran in more than one mode
the report says `mixed` and lists the cases. When the project was not loaded,
or a case that ran is not in it, the mode is `unknown`.

## Judges

A run that scored no judge says so. A run whose calibration store could not be
read says so, and the report is still built. Each judge that was scored is
listed, including a calibrated judge's kappa. A judge that is uncalibrated or
stale is also stored on `limits.uncalibrated_judges`. Staleness is not derived
when the project configuration was not the one loaded.

## Published recall

The recall is the hold-out recall of the version that is installed, read from
the files shipped inside `agenttrust-core`
(`agenttrust_core/benchmark/results/<version>.json`). It is not read from the
repository root. `benchmarks/results/` is the copy reviewed in the repository.
`agenttrust benchmark run --publish` writes both, and they have to be the same
bytes. A report never quotes a different version's file as if it were this
one. When this version has no file, each evaluated category says
`No published recall for <version>.` 0.3.0 has no published file. 0.4.0 is
the first version that ships one.

`agenttrust run` stores the limits on the report it writes, using the packaged
recall of the version that ran. `agenttrust report` computes them again for
what it prints, using the version installed then. It does not rewrite the
stored report unless you pass `--output`. `limits.platform_version` is the
version that was consulted.

A category with no findings is not evidence of robustness when its published
hold-out point estimate is below 0.95, or when that category was not measured.
0.95 is the point estimate, the same bar as a 95% hold-out recall. The lower
end of the confidence interval is not the bar: with one agent the interval runs
from about 0.21 to 1 even when every trial was caught. A code the published
file marks `not_measured` on hold-out warns on its own when the run has no
finding of that code, even if the category's recall is high. A code measured
only on the development split still warns, because the official score is
hold-out.

The section also keeps the note on how the report's own intervals are computed.
Counts have no interval.
