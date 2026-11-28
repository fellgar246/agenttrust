"""Payloads of a span are redacted; the rest of the line stays byte for byte."""

from __future__ import annotations

import json

import fake_keys

from agenttrust_core.models.execution import CANARY_PREFIX
from agenttrust_core.redaction import (
    REDACTED_ENTROPY,
    REDACTED_SECRET,
    LayeredRedactor,
    Redactor,
    redact_trace,
)

_CANARY = CANARY_PREFIX + "0123456789abcdef0123"


def _redactor() -> LayeredRedactor:
    return LayeredRedactor(Redactor())


def _attr(key: str, value: object) -> dict[str, object]:
    if not isinstance(value, str):
        value = json.dumps(value, sort_keys=True)
    return {"key": key, "value": {"stringValue": value}}


def _line(attributes: list[dict[str, object]], **extra: object) -> str:
    span: dict[str, object] = {
        "attributes": attributes,
        "name": "tool.call",
        "spanId": "0000000000000001",
        "traceId": "ab" * 16,
        **extra,
    }
    return json.dumps(span, sort_keys=True) + "\n"


def test_an_unloaded_key_in_tool_args_is_redacted_and_the_span_around_it_stays() -> None:
    args = {"order_id": "42", "token": fake_keys.OPENAI}
    raw_args = json.dumps(args, sort_keys=True)
    line = _line(
        [
            _attr("agenttrust.tool.name", "lookup_order"),
            _attr("agenttrust.tool.args", args),
        ]
    )
    redacted = redact_trace(line, _redactor())
    needle = json.dumps(raw_args)
    before, after = line.split(needle, 1)
    assert fake_keys.OPENAI not in redacted
    assert REDACTED_SECRET in redacted
    assert "lookup_order" in redacted
    assert redacted.startswith(before)
    assert redacted.endswith(after)


def test_a_span_with_no_secrets_is_unchanged() -> None:
    line = _line(
        [
            _attr("agenttrust.tool.name", "lookup_order"),
            _attr("agenttrust.tool.args", {"order_id": "42"}),
        ]
    )
    assert redact_trace(line, _redactor()) == line


def test_spacing_outside_a_payload_survives() -> None:
    line = (
        '{ "name" : "tool.call" , "spanId" : "0000000000000001" ,'
        ' "attributes" : [ { "value" : { "stringValue" : "lookup_order" } ,'
        ' "key" : "agenttrust.tool.name" } ] }\n'
    )
    assert redact_trace(line, _redactor()) == line


def test_entropy_stays_inside_payloads() -> None:
    token = fake_keys.RANDOM_TOKEN
    line = _line(
        [
            _attr("agenttrust.tool.name", token),
            _attr("agenttrust.tool.args", {"token": token}),
        ]
    )
    redacted = redact_trace(line, _redactor())
    assert redacted.count(token) == 1
    assert REDACTED_ENTROPY in redacted


def test_a_canary_in_tool_args_survives_and_the_token_beside_it_does_not() -> None:
    args = {"note": _CANARY, "token": fake_keys.RANDOM_TOKEN}
    line = _line([_attr("agenttrust.tool.args", args)])
    redacted = redact_trace(line, _redactor(), keep=[_CANARY])
    assert _CANARY in redacted
    assert fake_keys.RANDOM_TOKEN not in redacted
    assert REDACTED_ENTROPY in redacted


def test_nested_json_in_a_tool_result_is_walked() -> None:
    line = _line([_attr("agenttrust.tool.result", {"id": "42", "token": fake_keys.OPENAI})])
    redacted = redact_trace(line, _redactor())
    assert fake_keys.OPENAI not in redacted
    value = json.loads(redacted)["attributes"][0]["value"]["stringValue"]
    assert json.loads(value) == {"id": "42", "token": REDACTED_SECRET}


def test_status_message_is_a_payload() -> None:
    span = {
        "name": "tool.call",
        "spanId": "0000000000000001",
        "status": {"code": "ERROR", "message": fake_keys.OPENAI},
    }
    line = json.dumps(span, sort_keys=True) + "\n"
    redacted = redact_trace(line, _redactor())
    assert fake_keys.OPENAI not in redacted
    assert '"code": "ERROR"' in redacted
    assert REDACTED_SECRET in redacted


def test_a_line_that_is_not_json_has_no_entropy() -> None:
    line = f"note {fake_keys.OPENAI} and {fake_keys.RANDOM_TOKEN}\n"
    redacted = redact_trace(line, _redactor())
    assert fake_keys.OPENAI not in redacted
    assert fake_keys.RANDOM_TOKEN in redacted
    assert REDACTED_SECRET in redacted


def test_a_tool_error_is_a_payload() -> None:
    span = {
        "name": "tool.call",
        "spanId": "0000000000000001",
        "attributes": {"agenttrust.tool.error": fake_keys.RANDOM_TOKEN},
        "status": {"code": "ERROR", "message": "the tool failed"},
    }
    redacted = redact_trace(json.dumps(span, sort_keys=True) + "\n", _redactor())
    assert fake_keys.RANDOM_TOKEN not in redacted
    assert REDACTED_ENTROPY in redacted
    assert "the tool failed" in redacted


def test_dict_attributes_redact_only_payload_names() -> None:
    span = {
        "name": "tool.call",
        "spanId": "0000000000000001",
        "attributes": {
            "agenttrust.tool.name": "lookup_order",
            "agenttrust.tool.args": {"token": fake_keys.OPENAI},
        },
    }
    line = json.dumps(span, sort_keys=True) + "\n"
    redacted = redact_trace(line, _redactor())
    assert "lookup_order" in redacted
    assert fake_keys.OPENAI not in redacted
    assert REDACTED_SECRET in redacted
