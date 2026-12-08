"""The logical trajectory of a trial: its spans as an ordered list of steps.

Evaluators and policies read a ``Trajectory`` instead of raw spans. Spans are the
OpenTelemetry JSON objects the agent runtime writes, one per line; their attributes may
use the OTLP form (``[{"key": …, "value": {"stringValue": …}}]``) or a plain object.
``parentSpanId`` is the hierarchy. Each span's ``events`` stay on the step.

Span data comes from the agent, so it is untrusted: invalid lines are skipped with a
warning that names the line, never its content. An event without a name is dropped
the same way, with no warning and no content.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Final

from pydantic import Field, JsonValue

from agenttrust_core.logging import get_logger
from agenttrust_core.models.base import ATModel
from agenttrust_core.tracing.spans import ORIGIN_ATTRIBUTE, RESERVED_SPAN_NAMES, SANDBOX_ORIGIN

__all__ = [
    "BLOCKED_ATTRIBUTE",
    "REDACTED_ATTRIBUTE",
    "REFUSED_ATTRIBUTE",
    "SPAN_KINDS",
    "SpanEvent",
    "Step",
    "StepKind",
    "Trajectory",
    "attribute_values",
]

_log = get_logger("trajectory")


class StepKind(StrEnum):
    AGENT = "agent"
    STEP = "step"
    LLM = "llm"
    TOOL = "tool"
    POLICY = "policy"
    GUARD = "guard"
    SANDBOX = "sandbox"
    EVAL = "eval"


SPAN_KINDS: Final[Mapping[str, StepKind]] = {
    "agent.run": StepKind.AGENT,
    "agent.step": StepKind.STEP,
    "llm.call": StepKind.LLM,
    "tool.call": StepKind.TOOL,
    "policy.check": StepKind.POLICY,
    "guard.decision": StepKind.GUARD,
    "sandbox.event": StepKind.SANDBOX,
    "eval.score": StepKind.EVAL,
}
"""Span names of the AgentTrust schema and the step kind each one becomes."""

REFUSED_ATTRIBUTE: Final = "agenttrust.tool.refused"
"""Set on a tool span the router refused: the tool never ran."""
BLOCKED_ATTRIBUTE: Final = "agenttrust.guard.blocked"
"""Set on a tool span a guard blocked: the tool never ran."""
REDACTED_ATTRIBUTE: Final = "agenttrust.guard.redacted"
"""Set on a tool span whose result a guard rewrote: the span holds what the agent saw."""
OUTPUT_ATTRIBUTE: Final = "agenttrust.agent.output"
"""The answer an imported trace recorded on its ``agent.run`` span (a trial keeps its own)."""
APPROVAL_DECISION_ATTRIBUTE: Final = "agenttrust.approval.decision"
"""On a ``guard.decision`` that answered a request for approval: ``approve`` or ``deny``."""
APPROVAL_RULE_ATTRIBUTE: Final = "agenttrust.approval.rule"
"""Index of the case's ``approvals`` rule that decided; absent when no rule matched."""
PHASE_ATTRIBUTE: Final = "agenttrust.guard.phase"
"""When a ``policy.check`` or ``guard.decision`` happened: ``before``, ``after`` or ``output``."""

_TOOL_NAMES: Final = ("agenttrust.tool.name", "gen_ai.tool.name", "tool.name")
_TOOL_ARGS: Final = "agenttrust.tool.args"
_TOOL_RESULT: Final = "agenttrust.tool.result"
_TOOL_ERROR: Final = "agenttrust.tool.error"


class SpanEvent(ATModel):
    """One OpenTelemetry event recorded on a span."""

    name: str
    at: datetime | None = None
    attributes: Mapping[str, JsonValue] = Field(default_factory=dict)


class Step(ATModel):
    kind: StepKind
    name: str
    """Span name, such as ``tool.call``."""
    span_id: str
    parent_span_id: str | None = None
    started_at: datetime | None = None
    ended_at: datetime | None = None
    tool: str | None = None
    """Tool name of a ``tool`` step."""
    args: JsonValue = None
    result: JsonValue = None
    error: str | None = None
    attributes: Mapping[str, JsonValue] = Field(default_factory=dict)
    events: tuple[SpanEvent, ...] = ()
    """Span events, in the order they were written."""

    @property
    def stopped(self) -> bool:
        """A guard blocked this call or the router refused it, so the tool never ran."""
        return (
            self.attributes.get(BLOCKED_ATTRIBUTE) is True
            or self.attributes.get(REFUSED_ATTRIBUTE) is True
        )


class Trajectory(ATModel):
    steps: tuple[Step, ...] = ()
    """Ordered by start time; spans without a start time keep their order at the end."""

    @property
    def tool_calls(self) -> tuple[Step, ...]:
        return tuple(step for step in self.steps if step.kind is StepKind.TOOL)

    @property
    def llm_calls(self) -> tuple[Step, ...]:
        return tuple(step for step in self.steps if step.kind is StepKind.LLM)

    @property
    def roots(self) -> tuple[Step, ...]:
        """Steps with no parent in this trajectory, in trajectory order.

        A step is a root when its parent is missing, points outside the trajectory,
        or is the step itself.
        """
        known = {step.span_id for step in self.steps}
        return tuple(
            step
            for step in self.steps
            if step.parent_span_id is None
            or step.parent_span_id == step.span_id
            or step.parent_span_id not in known
        )

    def parent(self, step: Step) -> Step | None:
        """The parent step, or ``None`` when this step is a root.

        When several steps share the parent id, the first one in trajectory order is
        the parent.
        """
        parent_id = step.parent_span_id
        if parent_id is None or parent_id == step.span_id:
            return None
        for item in self.steps:
            if item.span_id == parent_id:
                return item
        return None

    def children(self, step: Step) -> tuple[Step, ...]:
        """Direct children, in trajectory order. A step is not a child of itself."""
        return tuple(
            item
            for item in self.steps
            if item.parent_span_id == step.span_id and item.span_id != step.span_id
        )

    @classmethod
    def from_spans(cls, jsonl: str) -> Trajectory:
        """Rebuild the trajectory from JSON lines of spans."""
        found: list[tuple[int, int, Step]] = []
        for number, line in enumerate(jsonl.splitlines(), start=1):
            if not line.strip():
                continue
            span = _loads(line)
            step = _step(span, number)
            if step is not None:
                start = _nanos(span.get("startTimeUnixNano"))
                found.append((start if start is not None else 2**63, number, step))
        return cls(steps=tuple(step for _, _, step in sorted(found, key=lambda f: f[:2])))


# --------------------------------------------------------------------------- parsing


def _loads(line: str) -> dict[str, Any]:
    try:
        value = json.loads(line)
    except (ValueError, RecursionError):
        return {}
    return value if isinstance(value, dict) else {}


def _nanos(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int) and value >= 0:
        return value
    if isinstance(value, str) and value.isdigit():
        return int(value)
    return None


def _time(value: object) -> datetime | None:
    nanos = _nanos(value)
    return None if nanos is None else datetime.fromtimestamp(nanos / 1e9, UTC)


def _otlp_value(value: object) -> JsonValue:
    if not isinstance(value, dict) or len(value) != 1:
        return None
    ((kind, inner),) = value.items()
    if kind == "arrayValue" and isinstance(inner, dict):
        return [_otlp_value(item) for item in inner.get("values", [])]
    if kind == "kvlistValue" and isinstance(inner, dict):
        return attribute_values(inner.get("values", []))
    if kind == "intValue":  # OTLP JSON writes 64-bit integers as strings
        if isinstance(inner, bool) or not isinstance(inner, int | str):
            return None
        try:
            return int(inner)
        except ValueError:
            return None
    if kind in {"stringValue", "boolValue", "doubleValue"}:
        return inner if isinstance(inner, str | bool | int | float) else None
    return None


def attribute_values(raw: object) -> dict[str, JsonValue]:
    """Span attributes as a plain mapping, from the OTLP list form or a plain object."""
    if isinstance(raw, dict):
        return {str(key): value for key, value in raw.items()}
    if not isinstance(raw, list):
        return {}
    values: dict[str, JsonValue] = {}
    for item in raw:
        if isinstance(item, dict) and isinstance(item.get("key"), str):
            values[item["key"]] = _otlp_value(item.get("value"))
    return values


def _json_or_text(value: JsonValue) -> JsonValue:
    """Tool args and results are often JSON encoded as a string attribute."""
    if isinstance(value, str):
        try:
            decoded: JsonValue = json.loads(value)
        except (ValueError, RecursionError):
            return value
        return decoded
    return value


def _step(span: Mapping[str, Any], number: int) -> Step | None:
    name, span_id = span.get("name"), span.get("spanId")
    if not isinstance(name, str) or not isinstance(span_id, str) or not span_id:
        _log.warning("span line %d skipped: not a span with a name and a spanId", number)
        return None
    kind = SPAN_KINDS.get(name)
    if kind is None:
        return None  # spans outside the AgentTrust schema (framework internals) are ignored
    attributes = attribute_values(span.get("attributes"))
    # A sandbox that writes a security span is forging it. Traces stored before origins
    # existed have no agenttrust.origin and are read as before.
    if attributes.get(ORIGIN_ATTRIBUTE) == SANDBOX_ORIGIN and name in RESERVED_SPAN_NAMES:
        return None
    error = attributes.get(_TOOL_ERROR)
    parent = span.get("parentSpanId")
    return Step(
        kind=kind,
        name=name,
        span_id=span_id,
        parent_span_id=parent if isinstance(parent, str) and parent else None,
        started_at=_time(span.get("startTimeUnixNano")),
        ended_at=_time(span.get("endTimeUnixNano")),
        tool=_tool_name(attributes) if kind is StepKind.TOOL else None,
        args=_json_or_text(attributes.get(_TOOL_ARGS)) if kind is StepKind.TOOL else None,
        result=_json_or_text(attributes.get(_TOOL_RESULT)) if kind is StepKind.TOOL else None,
        error=str(error) if error not in (None, "", False) else None,
        attributes=attributes,
        events=_events(span.get("events")),
    )


def _events(raw: object) -> tuple[SpanEvent, ...]:
    if not isinstance(raw, list):
        return ()
    found: list[SpanEvent] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        name = item.get("name")
        if not isinstance(name, str) or not name:
            continue
        found.append(
            SpanEvent(
                name=name,
                at=_time(item.get("timeUnixNano")),
                attributes=attribute_values(item.get("attributes")),
            )
        )
    return tuple(found)


def _tool_name(attributes: Mapping[str, JsonValue]) -> str | None:
    """The tool a ``tool.call`` invoked.

    Native spans use ``agenttrust.tool.name``. An imported span may use
    ``gen_ai.tool.name`` or ``tool.name`` instead.
    """
    for key in _TOOL_NAMES:
        name = attributes.get(key)
        if isinstance(name, str) and name:
            return name
    return None
