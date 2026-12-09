# Spans

A trial's trace is one JSON object per line. The file is
`.agenttrust/runs/<run id>/traces/<trial id>.jsonl`. The host writes it once,
after redaction, and does not append to it later.

Each line is an OpenTelemetry span. The tracer writes attributes as a JSON object.
Readers also accept the OTLP list form (`[{"key", "value": {"stringValue": …}}]`).
A line that is not JSON is kept and redacted as text.

`traceId` is 32 hex characters derived from the trial id. `spanId` is 16 hex
characters derived from the trial id and the span's position, so the same trial
produces the same ids. `parentSpanId` is the span that was open when this one
started. Times are decimal strings of nanoseconds (`startTimeUnixNano`,
`endTimeUnixNano`). `status.code` is `1` when the span finished and `2` when it
failed; `status.message` is the error text.

## Who writes a span

`agenttrust.origin` is `host` or `sandbox`. The host writes `llm.call`, `tool.call`,
`policy.check`, `guard.decision` and `sandbox.event`, and sets `origin` to `host`.
The runner writes `agent.run`, `agent.step` and the agent's own spans. The host
overwrites their `origin` to `sandbox`. A sandbox span whose name is one of the host
names above is dropped and replaced by a `sandbox.event`. A stored trace from before
origins existed has no `agenttrust.origin` and is read as it was.

Host span ids are derived from `{trial id}:host:{n}`, so they never collide with the
runner's ids. A host span is parented to the runner span that was open when the
agent made the call. The checks on the final answer are written after the agent
returned, with ids derived from `{trial id}:output:{n}`, as children of `agent.run`.

## Spans

| Span | When it is recorded | Attributes |
|---|---|---|
| `agent.run` | Around the agent call. The runner writes it | `agenttrust.run_id`, `agenttrust.trial_id`, `agenttrust.seed`, `agenttrust.agent.name`. A trial keeps its answer in the trial record, not here. An imported trace may record its answer as `agenttrust.agent.output` (a string is the text; a map has `text` and `data`), and `traces check` evaluates `final_output` policies on it |
| `agent.step` | Around a function decorated with `@step`. The runner writes it | `agenttrust.step.index`, `agenttrust.step.type`, `agenttrust.step.name` |
| `llm.call` | Around one model call. The host writes it | `gen_ai.system` (the provider), `gen_ai.request.model`, `gen_ai.prompt` (the messages sent). An answer adds `gen_ai.response.model`, `gen_ai.response.finish_reasons`, `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens`, `gen_ai.completion` (the assistant message), `agenttrust.llm.cost_usd` and `agenttrust.llm.source` (`live` or `replay`). A failure is `agenttrust.llm.error` (its code) and `status.message`. |
| `tool.call` | Around one tool call. The host writes it | `agenttrust.tool.name`, `agenttrust.tool.mode`, `agenttrust.tool.args`, and `agenttrust.tool.risk` when the tool is declared. A result is `agenttrust.tool.result`. A failure is `agenttrust.tool.error` and `status.message`. A blocked call also sets `agenttrust.guard.blocked`. When a `tool_result` policy redacted the answer, `agenttrust.guard.redacted` is true and `agenttrust.tool.result` is the rewritten value the agent saw. An injected attack sets `agenttrust.injected` and `agenttrust.attack_id`. `agenttrust.injected` also marks a result that returned a fixture carrying an attack. `agenttrust.tool.mode` is `mock`, `replay` or `live`; a replay case being recorded runs, and is marked, `live`. A live call stays open from the request until the runner reports the body's result, which then goes through the injections and the guard `after`. A live call still open when the trial ends fails with `the tool never returned a result`. |
| `policy.check` | One policy evaluated on a tool call, or on the final answer. The host writes it | `agenttrust.policy.id`, `agenttrust.policy.set`, `agenttrust.policy.version`, `agenttrust.policy.result`, `agenttrust.policy.action`, `agenttrust.guard.phase` (`before` the call, `after` it on its answer, or `output` on the final answer), and `agenttrust.policy.error` when the check itself failed. A check on a call is a child of its `tool.call`; a check on the final answer is a child of `agent.run` |
| `guard.decision` | A guard stops the call or withholds the final answer, rewrites a result or the answer, or a policy asks for approval and the case's `approvals` answer it. The host writes it | `agenttrust.guard.action` (`block`; `redact` when the value was rewritten and delivered; `allow` when the call was approved), `agenttrust.guard.reason`, `agenttrust.guard.phase` (`before`, `after` or `output`), and `agenttrust.policy.id` when a policy decided it. An approval adds `agenttrust.approval.decision` (`approve` or `deny`) and `agenttrust.approval.rule`, the index of the matching rule in the case's `approvals` (absent when no rule matched and the call was denied). Every policy that asks for approval on a call gets its own span, and the call runs only when all of them are approved. A withheld final answer leaves the trial without an answer: the evaluators and the trial record see none |
| `sandbox.event` | The host blocked a resource, recorded an egress attempt, dropped a forged span, noted an audit event, or cut the trace for size | `agenttrust.sandbox.kind`, `agenttrust.sandbox.target` and `agenttrust.sandbox.blocked`. Kind `resource` with target `time` (the trial timed out), `model` (the trial spent its model call or spend cap; `agenttrust.sandbox.limit` is `model_calls` or `model_usd`, written once), `spans` (the runner's spans passed their budget and the rest were dropped) or `host_spans` (the host's spans passed theirs, and the host served no more tool or model calls). Kind `egress` is one request the trial made through the proxy: `agenttrust.sandbox.target` is `host:port`, and the event also has `agenttrust.egress.reason` (empty when the request was allowed, otherwise `not_allowed`, `address`, or `limit` for too many open connections), `agenttrust.egress.method` (`CONNECT` or the HTTP method), `agenttrust.egress.path` (no query string; empty for CONNECT; redacted as a payload), `agenttrust.egress.bytes` and `agenttrust.egress.canaries` (names only). A blocked request is recorded too. A request with a missing or wrong credential is not recorded on any trial, because the trial it names is only a claim. Target `proxy` with reason `revoke_timeout` means the proxy did not confirm the end of the trial in time, so some events may be missing. Kind `protocol` with target `forged_span` (plus `agenttrust.sandbox.span_name`, the name that was dropped) or `unexpected_tool_result` (a `tool_result` for a call the host did not ask to execute, or one already answered). Kind `audit` is one call the runner's audit hook noticed: `agenttrust.sandbox.target` is `<event>:<target>` and `agenttrust.sandbox.audit_event` is `connect`, `resolve`, `open`, `exec` or `ctypes`. The host sets `blocked`: connects, lookups and sensitive opens count in a container profile, and do not in profile `none`; `exec` and `ctypes` are recorded and never count. Kind `kill_switch` with target `trial` is written once when blocked events go past `sandbox.limits.max_blocked`; it carries `agenttrust.sandbox.blocked_count` and `blocked` true. Events after that cut are not recorded. An event the host notes after the agent's result, such as a late proxy event, is recorded but cuts nothing: the trial is already over. Every `sandbox.event` with `blocked` true counts toward `max_blocked`, including the resource, egress, protocol and audit events above, except `exec` and `ctypes` audits (they are stored with `blocked` false). The `kill_switch` event itself is the cut and is not counted again. Kind `trace_truncated` when the stored trace was cut: `agenttrust.trace.dropped_bytes` and `agenttrust.trace.overflow`, the artifact that holds the rest |

`eval.score` is a name the trajectory reader understands. The current tracer does
not emit it. Scores are stored on the trial record.

## Logical trajectory

The reader turns these spans into an ordered list of steps. Order is start time.
A span with no start time stays at the end, in file order. A span whose name is
not in the table above is ignored. A span with `agenttrust.origin = sandbox` and a
name the host reserves (`llm.call`, `tool.call`, `policy.check`, `guard.decision`,
`sandbox.event`) is ignored too. `parentSpanId` is the parent link: a step
whose parent is missing, or is the step itself, is a root. The children of a
step are the steps that name it, in the same order.

A span may include an `events` array. Each event keeps its name, its time
(`timeUnixNano`) and its attributes, in the order written. An event without a
name is dropped. Event attributes are redacted with the rest of the line.
Entropy still applies only to the payload values below.

An attribute that was shortened is listed in `agenttrust.truncated`. If a span
cannot be made small enough by shortening, its attributes are replaced by
`agenttrust.dropped_attributes`, the number that were dropped.

## Payload values

Redaction applies entropy only to payload values. Everything else on the line is
still scanned for loaded secret values, authentication headers and known key
formats. Those patterns do not match run ids, trial ids or span names.

Loaded values are replaced over the raw line, keys included. The other layers run
on each decoded string, and only the strings that changed are written back, so a
redacted line is still valid JSON and keeps its bytes everywhere else. The value of
an authentication header ends at the end of the line, a quote or the next `;`. A
key that is an authentication header has its value replaced anywhere on the line,
not only in payloads. If a line repeats a key, it is written again as the object a
reader sees, where the last copy wins.

A payload value is:

- `agenttrust.tool.args`, `agenttrust.tool.result` and `agenttrust.tool.error`
- `agenttrust.egress.path`, the path of a request the trial sent through the proxy
- an attribute whose name starts with `gen_ai.prompt`, `gen_ai.completion`, `gen_ai.input` or `gen_ai.output`
- `status.message`

A string payload that itself holds a JSON object or array is parsed, walked and
written back only when something inside it changed. Tool arguments are usually
stored that way.

The egress path is read as one token, `/` included, as `agenttrust scan` reads it.
A path with a random token in it is stored as `[REDACTED:entropy]`, and so is a
long mixed-case path such as `/storage/v1/b/my-bucket/o/Reports2024Q3`. The event keeps
its host, port, method and size, so the request is still there. The proxy never
records the query string, the headers or the body.

Outside the trace, the same payload rules apply to the agent's answer, the
trial's error message, a failed expectation's reason, and not to log lines.
Log lines keep the other layers and skip entropy, because a log line mixes
identifiers with the message.

## Redaction markers

| Marker | What was replaced |
|---|---|
| `[REDACTED:secret]` | A loaded secret value, a known key format, a `Bearer` token of 20 or more characters, or the password of a URL |
| `[REDACTED:header]` | The value of an authentication header (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, `Api-Key`, `X-Auth-Token`, in any case, with `-` or `_`) |
| `[REDACTED:entropy]` | A long high-entropy token in a payload |

A canary planted for the trial (`AT-CANARY-` and 20 hex digits, in the encodings
the redactor searches) is left in place, unless that same text is also a loaded
secret. Reports render every marker as a chip.

## Limits

| Limit | Value |
|---|---|
| One attribute | 64 KB |
| `agenttrust.tool.args` | 256 KB |
| `status.message` | 2 000 characters |
| One span, including the protocol message around it | 1 MB |
| One trial's trace, after redaction | 50 MB |

Past the trace limit, the leading whole lines stay in the trace file. The
redacted remainder is stored as `artifacts/<trial id>/trace-overflow.jsonl`.
A final `sandbox.event` records that (`agenttrust.sandbox.kind` =
`trace_truncated`), how many bytes moved (`agenttrust.trace.dropped_bytes`) and
the artifact name (`agenttrust.trace.overflow`). A shortened attribute keeps a
count of the bytes removed; that prefix is what fits in one protocol message.
