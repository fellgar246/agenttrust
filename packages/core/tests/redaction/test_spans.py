"""Payloads of a span are redacted; the rest of the line stays byte for byte."""

from __future__ import annotations

import json

import fake_keys

from agenttrust_core.models.execution import CANARY_PREFIX
from agenttrust_core.redaction import (
    REDACTED_ENTROPY,
    REDACTED_HEADER,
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


def test_an_egress_path_with_a_random_token_is_redacted_and_the_event_stays() -> None:
    token = fake_keys.RANDOM_TOKEN
    span = {
        "name": "sandbox.event",
        "spanId": "0000000000000001",
        "attributes": {
            "agenttrust.sandbox.kind": "egress",
            "agenttrust.sandbox.target": "api.example.com:80",
            "agenttrust.egress.method": "GET",
            "agenttrust.egress.path": f"/v1/{token}/orders",
        },
    }
    line = json.dumps(span, sort_keys=True) + "\n"
    redacted = json.loads(redact_trace(line, _redactor()))["attributes"]
    # The whole path is one entropy token, as for ``agenttrust scan``.
    assert redacted["agenttrust.egress.path"] == REDACTED_ENTROPY
    assert redacted["agenttrust.sandbox.target"] == "api.example.com:80"
    assert redacted["agenttrust.egress.method"] == "GET"


def test_a_plain_egress_path_is_unchanged() -> None:
    line = _line([_attr("agenttrust.egress.path", "/v1/orders/1001")])
    assert redact_trace(line, _redactor()) == line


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


def _steps(jsonl: str) -> int:
    from agenttrust_core.models.trajectory import Trajectory

    return len(Trajectory.from_spans(jsonl).steps)


def test_a_cookie_in_tool_args_keeps_the_line_json_and_the_step() -> None:
    args = {"url": "https://example.test", "headers": "Cookie: sid=abc; theme=dark"}
    line = _line([_attr("agenttrust.tool.name", "http"), _attr("agenttrust.tool.args", args)])
    redacted = redact_trace(line, _redactor())
    span = json.loads(redacted)
    value = json.loads(span["attributes"][1]["value"]["stringValue"])
    assert value["headers"] == f"Cookie: sid={REDACTED_HEADER}; theme={REDACTED_HEADER}"
    assert _steps(line) == _steps(redacted) == 1


def test_a_header_outside_a_payload_stops_at_the_closing_quote() -> None:
    for note in ("Cookie: a=b", 'Authorization: abc"def', "set it with x-api-key=k1; done"):
        line = json.dumps({"name": "tool.call", "attributes": {"note": note, "x": 1}}) + "\n"
        span = json.loads(redact_trace(line, _redactor()))
        assert REDACTED_HEADER in span["attributes"]["note"]
        assert span["attributes"]["x"] == 1


def test_an_auth_header_key_outside_a_payload_is_replaced() -> None:
    line = json.dumps(
        {"name": "sandbox.event", "attributes": {"headers": {"Authorization": "abc", "n": 2}}}
    )
    span = json.loads(redact_trace(line, _redactor()))
    assert span["attributes"]["headers"] == {"Authorization": REDACTED_HEADER, "n": 2}


def test_status_fields_other_than_the_message_skip_entropy() -> None:
    token = fake_keys.RANDOM_TOKEN
    line = json.dumps({"name": "tool.call", "status": {"code": 2, "note": token}}) + "\n"
    assert redact_trace(line, _redactor()) == line


def test_otlp_attribute_fields_beside_the_value_are_not_payload() -> None:
    token = fake_keys.RANDOM_TOKEN
    attribute = {"key": "agenttrust.tool.args", "value": {"stringValue": token}, "note": token}
    span = json.loads(redact_trace(_line([attribute, "loose"]), _redactor()))
    assert span["attributes"][0]["value"]["stringValue"] == REDACTED_ENTROPY
    assert span["attributes"][0]["note"] == token
    assert span["attributes"][1] == "loose"


def test_a_json_line_that_is_not_an_object_is_still_redacted() -> None:
    key = fake_keys.OPENAI
    line = json.dumps(["note", f"Bearer {key}"]) + "\n"
    assert json.loads(redact_trace(line, _redactor())) == ["note", REDACTED_SECRET]


def test_a_duplicate_key_cannot_hide_a_secret_in_its_first_copy() -> None:
    key = fake_keys.OPENAI
    body = '{"name": "tool.call", "attributes": {"note": "' + key + '", "note": "ok"}}'
    redacted = redact_trace(body + "\n", _redactor())
    assert key not in redacted
    assert json.loads(redacted) == {"name": "tool.call", "attributes": {"note": "ok"}}


def test_a_line_with_nan_is_still_spliced() -> None:
    key = fake_keys.OPENAI
    body = '{"name": "tool.call", "attributes": {"score": NaN, "note": "' + key + '"}}'
    redacted = redact_trace(body, _redactor())
    assert key not in redacted
    assert json.loads(redacted)["attributes"]["note"] == REDACTED_SECRET


def test_a_loaded_secret_used_as_a_key_is_replaced() -> None:
    line = json.dumps({"name": "tool.call", "attributes": {"hunter2-secret": 1}}) + "\n"
    redacted = redact_trace(line, LayeredRedactor(Redactor(["hunter2-secret"])))
    assert json.loads(redacted) == {"name": "tool.call", "attributes": {REDACTED_SECRET: 1}}


def test_the_extra_layer_runs_on_json_lines() -> None:
    line = json.dumps({"name": "tool.call", "attributes": {"note": "internal-host"}}) + "\n"
    redactor = LayeredRedactor(Redactor(), extra=Redactor(["internal-host"]))
    assert "internal-host" not in redact_trace(line, redactor)


def test_every_json_literal_survives_a_splice_byte_for_byte() -> None:
    key = fake_keys.OPENAI
    body = (
        '{"name": "tool.call", "flags": [true, false, null, -12.5e3, Infinity, -Infinity],'
        ' "empty": {}, "none": [ ], "esc": "a\\\\", "attributes": {"note": "' + key + '"}}'
    )
    redacted = redact_trace(body + "\r\n", _redactor())
    assert redacted == body.replace(key, REDACTED_SECRET) + "\r\n"


def test_blank_lines_stay() -> None:
    assert redact_trace("\n  \n", _redactor()) == "\n  \n"


def test_an_auth_header_key_with_a_flag_value_is_walked_on() -> None:
    headers = {"Cookie": True, "x": "Cookie: a=b"}
    line = json.dumps({"name": "s", "attributes": {"headers": headers}})
    span = json.loads(redact_trace(line, _redactor()))
    assert span["attributes"]["headers"] == {"Cookie": True, "x": f"Cookie: a={REDACTED_HEADER}"}


def test_a_duplicate_key_line_with_list_attributes_is_spliced_after_rewriting() -> None:
    key = fake_keys.OPENAI
    attrs = json.dumps([_attr("agenttrust.tool.args", f"Bearer {key}")])
    body = '{"name": "a", "name": "tool.call", "attributes": ' + attrs + "}"
    span = json.loads(redact_trace(body, _redactor()))
    assert span["name"] == "tool.call"
    assert span["attributes"][0]["value"]["stringValue"] == REDACTED_SECRET


def test_a_json_array_in_a_payload_is_walked_and_closed() -> None:
    args = [{"Authorization": "abc"}, ["plain"]]
    line = _line([_attr("agenttrust.tool.args", args)])
    span = json.loads(redact_trace(line, _redactor()))
    value = json.loads(span["attributes"][0]["value"]["stringValue"])
    assert value == [{"Authorization": REDACTED_HEADER}, ["plain"]]
