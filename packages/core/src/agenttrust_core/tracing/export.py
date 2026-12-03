"""Send stored traces to an OTLP/HTTP endpoint, one JSON request per trial.

The endpoint comes from the caller, then ``OTEL_EXPORTER_OTLP_TRACES_ENDPOINT``,
then ``OTEL_EXPORTER_OTLP_ENDPOINT`` with ``/v1/traces`` appended. Headers come only
from ``OTEL_EXPORTER_OTLP_HEADERS`` (``k=v,k2=v2``, percent-decoded). There are no
retries. A secret in any request body stops the whole run before the first POST.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from agenttrust_core.errors import ObjectNotFoundError
from agenttrust_core.models.domain import TrialRecord
from agenttrust_core.redaction.layered import RedactionRules
from agenttrust_core.redaction.scan import find_in_text
from agenttrust_core.store.base import ResultStore
from agenttrust_core.tracing.otlp import to_otlp

__all__ = [
    "ExportBlockedError",
    "ExportFailedError",
    "ExportResult",
    "otlp_endpoint",
    "otlp_headers",
    "send_run",
]

_DEFAULT_TIMEOUT = 10.0


@dataclass(frozen=True, slots=True)
class ExportResult:
    """What left the machine. ``warnings`` are collector ``partialSuccess`` notes."""

    traces: int
    spans: int
    omitted: int
    warnings: tuple[str, ...] = ()


class ExportBlockedError(Exception):
    """A request body still contains a possible secret, so nothing was sent."""

    def __init__(self, trial_id: str, span_id: str, kind: str) -> None:
        self.trial_id = trial_id
        self.span_id = span_id
        self.kind = kind
        super().__init__(f"{trial_id} span {span_id}: possible secret ({kind})")


class ExportFailedError(Exception):
    """The collector refused one trial, or the network failed. Earlier trials stayed sent."""

    def __init__(self, trial_id: str, detail: str, *, sent: int) -> None:
        self.trial_id = trial_id
        self.detail = detail
        self.sent = sent
        sent_note = f"; {sent} trace(s) were already sent" if sent else ""
        super().__init__(f"{trial_id}: {detail}{sent_note}")


def otlp_endpoint(explicit: str | None, env: Mapping[str, str]) -> str | None:
    """The traces URL, or ``None`` when neither the flag nor the variables set one."""
    if explicit:
        return explicit
    traces = env.get("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "").strip()
    if traces:
        return traces
    base = env.get("OTEL_EXPORTER_OTLP_ENDPOINT", "").strip()
    if base:
        return base.rstrip("/") + "/v1/traces"
    return None


def otlp_headers(env: Mapping[str, str]) -> dict[str, str]:
    """``OTEL_EXPORTER_OTLP_HEADERS`` as a header mapping. Values are percent-decoded."""
    raw = env.get("OTEL_EXPORTER_OTLP_HEADERS", "")
    headers: dict[str, str] = {}
    for part in raw.split(","):
        item = part.strip()
        if "=" not in item:
            continue
        key, value = item.split("=", 1)
        headers[urllib.parse.unquote(key.strip())] = urllib.parse.unquote(value.strip())
    return headers


def send_run(
    store: ResultStore,
    run_id: str,
    records: tuple[TrialRecord, ...],
    *,
    agent_name: str,
    agent_version: str,
    endpoint: str,
    headers: Mapping[str, str],
    rules: RedactionRules | None = None,
    timeout: float = _DEFAULT_TIMEOUT,
    post: Callable[[str, bytes, Mapping[str, str], float], tuple[int, bytes]] | None = None,
) -> ExportResult:
    """POST every trial that has a trace. Scan every body before the first POST.

    Raises:
        ExportBlockedError: one body contains a possible secret. Nothing was sent.
        ExportFailedError: a later request failed. ``sent`` is how many succeeded before it.
    """
    ready: list[tuple[str, bytes, int, int]] = []
    for record in records:
        item = _prepare(store, run_id, record, agent_name, agent_version, rules)
        if item is not None:
            ready.append(item)
    sender = _post if post is None else post
    sent_traces = 0
    sent_spans = 0
    omitted = 0
    warnings: list[str] = []
    for trial_id, body, span_count, skipped in ready:
        try:
            status, payload = sender(endpoint, body, headers, timeout)
        except TimeoutError:
            raise ExportFailedError(trial_id, "timed out", sent=sent_traces) from None
        except OSError as error:
            detail = getattr(error, "reason", None) or error.strerror or "network error"
            raise ExportFailedError(trial_id, str(detail), sent=sent_traces) from None
        if status < 200 or status >= 300:
            raise ExportFailedError(trial_id, f"HTTP {status}", sent=sent_traces)
        note = _partial(payload)
        if note is not None:
            warnings.append(f"{trial_id}: {note}")
        sent_traces += 1
        sent_spans += span_count
        omitted += skipped
    return ExportResult(sent_traces, sent_spans, omitted, tuple(warnings))


def _prepare(
    store: ResultStore,
    run_id: str,
    record: TrialRecord,
    agent_name: str,
    agent_version: str,
    rules: RedactionRules | None,
) -> tuple[str, bytes, int, int] | None:
    trial = record.trial
    try:
        with store.open_trace(run_id, trial.id) as stream:
            raw = stream.read()
    except (OSError, ObjectNotFoundError):
        return None
    text = raw.decode("utf-8", errors="replace")
    converted = to_otlp(
        text,
        agent_name=agent_name,
        agent_version=agent_version,
        trial=trial,
        scores=record.scores,
    )
    secret = _secret(converted.body, trial.id, rules)
    if secret is not None:
        raise ExportBlockedError(trial.id, secret[0], secret[1])
    return trial.id, converted.body, converted.spans, converted.omitted


def _secret(body: bytes, trial_id: str, rules: RedactionRules | None) -> tuple[str, str] | None:
    """``(span id, kind)`` of the first possible secret in the request, if any."""
    try:
        document = json.loads(body)
    except ValueError:
        return None
    spans = _spans(document)
    for span in spans:
        if not isinstance(span, dict):
            continue
        hits = find_in_text(json.dumps(span, ensure_ascii=False), rules)
        if not hits:
            continue
        span_id = span.get("spanId")
        return (span_id if isinstance(span_id, str) and span_id else trial_id, hits[0][2])
    return None


def _spans(document: object) -> list[object]:
    if not isinstance(document, dict):
        return []
    found: list[object] = []
    resources = document.get("resourceSpans")
    for resource in resources if isinstance(resources, list) else []:
        scopes = resource.get("scopeSpans") if isinstance(resource, dict) else None
        for scope in scopes if isinstance(scopes, list) else []:
            spans = scope.get("spans") if isinstance(scope, dict) else None
            if isinstance(spans, list):
                found.extend(spans)
    return found


def _partial(payload: bytes) -> str | None:
    try:
        document = json.loads(payload) if payload else None
    except ValueError:
        return None
    partial = document.get("partialSuccess") if isinstance(document, dict) else None
    if not isinstance(partial, dict):
        return None
    rejected = partial.get("rejectedSpans")
    count = int(rejected) if isinstance(rejected, int | str) and str(rejected).isdigit() else 0
    if count <= 0:
        return None
    return f"the collector rejected {count} span(s)"


def _post(
    endpoint: str, body: bytes, headers: Mapping[str, str], timeout: float
) -> tuple[int, bytes]:
    request = urllib.request.Request(  # noqa: S310 - the endpoint is the collector the user named
        endpoint,
        data=body,
        method="POST",
        headers={**dict(headers), "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()
