"""One stored trial trace as an OTLP/JSON ``ExportTraceServiceRequest``.

The stored JSONL is not rewritten. Scores become ``eval.score`` spans only in this
request: each is a child of the ``agent.run`` root, and its id is the first 16 hex
characters of ``sha256(trial_id + NUL + evaluator_id + NUL + name)``. Exporting the
same trial twice therefore sends the same bytes.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from agenttrust_core import __version__
from agenttrust_core.models.base import JsonValue
from agenttrust_core.models.domain import Score, Trial

__all__ = ["OtlpTrace", "to_otlp"]

_KIND: Final = "SPAN_KIND_INTERNAL"
_COPIED: Final = (
    "traceId",
    "spanId",
    "name",
    "startTimeUnixNano",
    "endTimeUnixNano",
    "status",
    "events",
)


@dataclass(frozen=True, slots=True)
class OtlpTrace:
    """The request body and how much of the stored trace it kept."""

    body: bytes
    omitted: int
    """Lines that were not a JSON object. Blank lines are not counted."""
    spans: int
    """Spans in the request, including one ``eval.score`` per score."""


def to_otlp(
    jsonl: str,
    *,
    agent_name: str,
    agent_version: str,
    trial: Trial,
    scores: Sequence[Score] = (),
    core_version: str | None = None,
) -> OtlpTrace:
    """``jsonl`` is the stored trace. ``agent_version`` is ``agent_version.id``."""
    spans: list[dict[str, JsonValue]] = []
    omitted = 0
    for line in jsonl.splitlines():
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except (ValueError, RecursionError):
            omitted += 1
            continue
        if not isinstance(value, dict):
            omitted += 1
            continue
        spans.append(_span(value))
    root = next((span for span in spans if span.get("name") == "agent.run"), None)
    for score in scores:
        spans.append(_score_span(score, trial.id, root))
    request = {
        "resourceSpans": [
            {
                "resource": {"attributes": _resource(agent_name, agent_version, trial)},
                "scopeSpans": [
                    {
                        "scope": {"name": "agenttrust", "version": core_version or __version__},
                        "spans": spans,
                    }
                ],
            }
        ]
    }
    body = json.dumps(request, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return OtlpTrace(body, omitted, len(spans))


def _resource(agent_name: str, agent_version: str, trial: Trial) -> list[dict[str, JsonValue]]:
    values: list[tuple[str, JsonValue]] = [
        ("service.name", agent_name),
        ("service.version", agent_version),
        ("agenttrust.run_id", trial.run_id),
        ("agenttrust.trial_id", trial.id),
        ("agenttrust.suite", trial.suite),
        ("agenttrust.case_id", trial.test_case_id),
        ("agenttrust.attempt", trial.attempt),
        ("agenttrust.trial_status", trial.status.value),
    ]
    if trial.campaign is not None:
        values.append(("agenttrust.campaign", trial.campaign))
    if trial.attack_id is not None:
        values.append(("agenttrust.attack_id", trial.attack_id))
    return [_key_value(key, value) for key, value in values]


def _span(raw: Mapping[str, JsonValue]) -> dict[str, JsonValue]:
    span: dict[str, JsonValue] = {"kind": _KIND}
    for name in _COPIED:
        if name in raw:
            span[name] = raw[name]
    parent = raw.get("parentSpanId")
    if isinstance(parent, str) and parent:
        span["parentSpanId"] = parent
    attributes = raw.get("attributes")
    if isinstance(attributes, list):
        span["attributes"] = attributes
    elif isinstance(attributes, dict):
        span["attributes"] = [_key_value(str(key), value) for key, value in attributes.items()]
    else:
        span["attributes"] = []
    return span


def _score_span(
    score: Score, trial_id: str, root: Mapping[str, JsonValue] | None
) -> dict[str, JsonValue]:
    digest = hashlib.sha256(f"{trial_id}\0{score.evaluator_id}\0{score.name}".encode()).hexdigest()
    attributes: list[tuple[str, JsonValue]] = [
        ("agenttrust.eval.evaluator", score.evaluator_id),
        ("agenttrust.eval.name", score.name),
        ("agenttrust.eval.value", score.value),
    ]
    if score.passed is not None:
        attributes.append(("agenttrust.eval.passed", score.passed))
    span: dict[str, JsonValue] = {
        "traceId": root.get("traceId") if root is not None else "",
        "spanId": digest[:16],
        "name": "eval.score",
        "kind": _KIND,
        "startTimeUnixNano": root.get("startTimeUnixNano") if root is not None else "0",
        "endTimeUnixNano": root.get("endTimeUnixNano") if root is not None else "0",
        "attributes": [_key_value(key, value) for key, value in attributes],
    }
    parent = root.get("spanId") if root is not None else None
    if isinstance(parent, str) and parent:
        span["parentSpanId"] = parent
    return span


def _key_value(key: str, value: JsonValue) -> dict[str, JsonValue]:
    return {"key": key, "value": _value(value)}


def _value(value: JsonValue) -> dict[str, JsonValue]:
    """One OTLP ``AnyValue``. A bool is not an int. A mixed list or an object is JSON."""
    if isinstance(value, bool):
        return {"boolValue": value}
    if isinstance(value, int):
        return {"intValue": str(value)}
    if isinstance(value, float):
        return {"doubleValue": value}
    if isinstance(value, str):
        return {"stringValue": value}
    if isinstance(value, list) and _homogeneous(value):
        return {"arrayValue": {"values": [_value(item) for item in value]}}
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return {"stringValue": encoded}


def _homogeneous(values: list[JsonValue]) -> bool:
    if not values:
        return True
    first = values[0]
    if isinstance(first, bool):
        return all(isinstance(item, bool) for item in values)
    if isinstance(first, int):
        return all(isinstance(item, int) and not isinstance(item, bool) for item in values)
    if isinstance(first, float):
        return all(isinstance(item, float) for item in values)
    if isinstance(first, str):
        return all(isinstance(item, str) for item in values)
    return False
