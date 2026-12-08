# Export and check traces

`agenttrust traces export` sends a stored run to an OTLP collector. `agenttrust traces
check` runs this project's policies on traces that came from somewhere else. Neither
command starts a new run.

## Export

```bash
uv run agenttrust traces export latest --endpoint http://localhost:4318/v1/traces
```

The run is `latest` when you omit it. An id, `tag:<name>` or `branch:<name>@latest`
name one the same way `agenttrust compare` does. `--trial <id>` sends only that trial.

One HTTP POST carries one trial, as OTLP/JSON (`Content-Type: application/json`).
There is no gRPC client and no retry. A request that does not succeed stops the
command; trials already accepted stay accepted, and the message says how many.

The endpoint is chosen in this order:

1. `--endpoint`
2. `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`, used as given
3. `OTEL_EXPORTER_OTLP_ENDPOINT` with `/v1/traces` appended

With none of those set, or with a URL that is not `http` or `https`, the command
exits 2. `agenttrust run` does not export on its own.

Headers come only from `OTEL_EXPORTER_OTLP_HEADERS` (`key=value,key2=value2`,
percent-encoded). Their values are treated as secrets: they are not written to the
terminal or the log.

Before the first request, every span is scanned with this project's redaction,
including the exact values of the secrets it loads now, so a trace stored before a
redaction change is still caught. A possible secret is reported as the trial, the span and the kind. The value is not
printed, and nothing from the run is sent.

A collector `partialSuccess` is a warning. The collector's own message is not
printed, because it can echo the data it rejected.

The resource names the agent (`service.name`) and the agent version
(`service.version`). Each score is an `eval.score` span under `agent.run`. The
rationale is not included.

### Jaeger locally

```bash
docker run --rm -p 4318:4318 -p 16686:16686 jaegertracing/all-in-one:1.64.0
uv run agenttrust traces export latest --endpoint http://localhost:4318/v1/traces
```

Open `http://localhost:16686` and select the agent. The trace lists the stored
spans and one `eval.score` span per score.

### Continuous integration

The [gate workflow](../../examples/ci/github-actions.yml) exports after `agenttrust
run` when the repository variable `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` is set.
Put collector credentials in `OTEL_EXPORTER_OTLP_HEADERS` as a secret environment
variable, not in the workflow file.

## Check an imported trace

```bash
uv run agenttrust traces check ./trace.jsonl
uv run agenttrust traces check ./otlp-directory --format json
```

The path is a `.jsonl` or `.json` file, or a directory of them. A line is one span
or one OTLP/JSON request. `tool.call` is recognized from `agenttrust.tool.name`,
and also from `gen_ai.tool.name` or `tool.name`.

The project's policies run offline. A policy that would block is `would_block`;
one that would require approval is `would_require_approval`. A `policy.check`
span that recorded a real decision keeps that action. Nothing is written to
`.agenttrust/`.

Exit code 0 means no policy matched, 1 means at least one did, and 2 means the
path or the project could not be read.

The trace is redacted before the policies see it. A planted key does not appear
in the output.

## What a project redacts

`redaction:` in `agenttrust.yaml` is optional. Without it, the built-in layers
run: exact secret values, authentication headers, known key formats, and
high-entropy tokens in payloads.

```yaml
redaction:
  entropy: true
  pii: []
  patterns:
    - name: internal-token
      regex: itk_[A-Za-z0-9]{8}
  detectors: []
```

- `patterns` run on every string, after the known formats. The name is the marker,
  `[REDACTED:internal-token]`. `secret`, `header` and `entropy` are reserved.
  A pattern must compile and must not match the empty string. Fifty is the limit.
- `entropy: false` leaves high-entropy tokens in place. Known key formats are
  still redacted.
- `pii` lists any of `email`, `credit_card` and `ssn`. All are off unless listed,
  and all run only on payloads. A card number is 13 to 19 digits, optional spaces
  or hyphens, and it must pass the Luhn check. An SSN is `ddd-dd-dddd`, skipping
  numbers that are never issued (area `000`, `666` or `9xx`, group `00`, serial
  `0000`).
- `detectors` names entry points in the `agenttrust.redaction_detectors` group.
  Each object's `find` returns `(start, end)` ranges. The configured name is the
  marker. An exception while redacting a trial stores an error and no trace.

Canaries (`AT-CANARY-` plus 20 hex digits) stay, so a leak can still be detected.

Changing this block does not change the agent version.

`email` rewrites addresses before policies read the trace. `no-external-email`
then sees `[REDACTED:email]` instead of the address, so turn email redaction on
only when that policy is not how you want the address judged.

A log line gets the patterns only. Entropy, PII and detectors stay off there,
because a log line is not a payload.

`agenttrust scan --project` uses the same rules and reports a custom pattern by
its name. The current directory is used when it contains `agenttrust.yaml` and
`--project` is omitted.
