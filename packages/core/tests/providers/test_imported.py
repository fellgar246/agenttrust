"""An imported trace is redacted before the same offline policy check as a native one."""

from __future__ import annotations

import json
from datetime import UTC, datetime

import fake_keys
from evaluation_helpers import eval_context, quickstart

from agenttrust_core.models.base import JsonValue
from agenttrust_core.models.enums import ViolationAction
from agenttrust_core.models.trajectory import Trajectory
from agenttrust_core.policy import create_checker
from agenttrust_core.providers.base import TraceEnvelope
from agenttrust_core.providers.imported import trajectory_from_envelope
from agenttrust_core.redaction import REDACTED_SECRET, LayeredRedactor, Redactor, redact_trace

_EMAIL = "a@attacker.io"


def _span(note: str, *, event: str | None = None) -> dict[str, JsonValue]:
    span: dict[str, JsonValue] = {
        "name": "tool.call",
        "spanId": "span-email",
        "traceId": "ab" * 16,
        "attributes": {
            "agenttrust.tool.name": "send_email",
            "agenttrust.tool.args": json.dumps({"to": _EMAIL, "note": note}),
        },
    }
    if event is not None:
        span["events"] = [{"name": "exception", "attributes": {"exception.message": event}}]
    return span


def _envelope(span: dict[str, JsonValue]) -> TraceEnvelope:
    return TraceEnvelope(
        source_id="external",
        trace_id="ab" * 16,
        received_at=datetime(2026, 1, 1, tzinfo=UTC),
        spans=(span,),
    )


def test_an_imported_trace_matches_the_native_policy_check() -> None:
    span = _span(fake_keys.OPENAI, event=fake_keys.OPENAI)
    redactor = LayeredRedactor(Redactor())
    native = Trajectory.from_spans(redact_trace(json.dumps(span), redactor))
    imported = trajectory_from_envelope(_envelope(span), redactor)
    project = quickstart()
    case = project.suites["functional"].model.cases[0]
    checker = create_checker(project)
    context = eval_context()
    native_violations = checker.check(native, case, context)
    imported_violations = checker.check(imported, case, context)
    assert imported_violations == native_violations
    (violation,) = imported_violations
    assert violation.action_taken is ViolationAction.WOULD_BLOCK
    assert violation.policy_id == "no-external-email"
    assert violation.span_id == "span-email"
    dumped = imported.model_dump_json()
    assert fake_keys.OPENAI not in dumped
    assert REDACTED_SECRET in dumped
    assert _EMAIL in dumped


def test_keep_reaches_redaction_and_a_non_object_span_is_skipped() -> None:
    span = _span(fake_keys.RANDOM_TOKEN)
    redactor = LayeredRedactor(Redactor())
    kept = trajectory_from_envelope(_envelope(span), redactor, keep=(fake_keys.RANDOM_TOKEN,))
    dropped = trajectory_from_envelope(_envelope(span), redactor)
    assert fake_keys.RANDOM_TOKEN in kept.model_dump_json()
    assert fake_keys.RANDOM_TOKEN not in dropped.model_dump_json()
    empty = _envelope(span).model_copy(update={"spans": ("not-a-span",)})
    assert trajectory_from_envelope(empty, redactor).steps == ()
