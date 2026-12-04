"""The layers run in order, and a later one does not rewrite an earlier marker."""

from __future__ import annotations

import json

import fake_keys

from agenttrust_core.models.config import RedactionConfig, RedactionPattern
from agenttrust_core.models.execution import CANARY_PREFIX
from agenttrust_core.redaction import (
    REDACTED_ENTROPY,
    REDACTED_HEADER,
    REDACTED_SECRET,
    LayeredRedactor,
    Redactor,
)

_CANARY = CANARY_PREFIX + "0123456789abcdef0123"
_LOADED = "db-password-for-the-header"


def _redactor(*secrets: str) -> LayeredRedactor:
    return LayeredRedactor(Redactor(secrets))


def test_a_loaded_key_is_replaced_once() -> None:
    text = f"before {fake_keys.OPENAI} after"
    assert _redactor(fake_keys.OPENAI).redact(text) == f"before {REDACTED_SECRET} after"


def test_a_loaded_secret_inside_a_header_stays_a_secret_marker() -> None:
    text = f"Authorization: {_LOADED}"
    assert _redactor(_LOADED).redact(text) == f"Authorization: {REDACTED_SECRET}"


def test_a_bearer_token_under_authorization_is_a_header() -> None:
    text = f"Authorization: Bearer {'a' * 20}"
    assert _redactor().redact(text) == f"Authorization: {REDACTED_HEADER}"


def test_entropy_runs_only_when_the_text_is_a_payload() -> None:
    text = f"token {fake_keys.RANDOM_TOKEN}"
    redactor = _redactor()
    assert fake_keys.RANDOM_TOKEN in redactor.redact(text)
    assert redactor.redact(text, payload=True) == f"token {REDACTED_ENTROPY}"


def test_keep_leaves_a_canary_beside_a_real_key() -> None:
    text = f"{_CANARY} {fake_keys.OPENAI}"
    redacted = _redactor().redact(text, payload=True, keep=[_CANARY])
    assert _CANARY in redacted
    assert fake_keys.OPENAI not in redacted
    assert REDACTED_SECRET in redacted


def test_json_headers_follow_the_same_order() -> None:
    value = {
        "Authorization": f"Bearer {'b' * 20}",
        "X-Api-Key": _LOADED,
        "note": fake_keys.OPENAI,
    }
    assert _redactor(_LOADED).redact_json(value) == {
        "Authorization": REDACTED_HEADER,
        "X-Api-Key": REDACTED_SECRET,
        "note": REDACTED_SECRET,
    }


def test_a_string_that_holds_json_is_walked_and_kept_when_unchanged() -> None:
    inner = json.dumps({"id": "42", "token": fake_keys.OPENAI}, sort_keys=True)
    untouched = json.dumps({"id": "42"}, sort_keys=True)
    redacted = _redactor().redact_json({"args": inner, "plain": untouched})
    assert redacted == {
        "args": json.dumps({"id": "42", "token": REDACTED_SECRET}, sort_keys=True),
        "plain": untouched,
    }


def test_detected_layers_skip_exact_values_entropy_and_markers() -> None:
    redactor = _redactor(_LOADED)
    text = f"{_LOADED} {fake_keys.RANDOM_TOKEN} Bearer {fake_keys.OPENAI}"
    assert redactor.redact_detected(text) == f"{_LOADED} {fake_keys.RANDOM_TOKEN} {REDACTED_SECRET}"
    assert redactor.redact_detected(f" {REDACTED_HEADER} ") == f" {REDACTED_HEADER} "


def test_the_extra_layer_runs_alone_when_asked() -> None:
    assert _redactor().redact_extra("internal-host") == "internal-host"
    extra = LayeredRedactor(Redactor(), extra=Redactor(["internal-host"]))
    assert extra.redact_extra("at internal-host") == f"at {REDACTED_SECRET}"


def test_bytes_that_are_not_utf8_get_exact_values_and_the_extra_layer() -> None:
    data = b"\xff " + _LOADED.encode() + b" internal-host"
    assert _redactor(_LOADED).redact_bytes(data) == (
        b"\xff " + REDACTED_SECRET.encode() + b" internal-host"
    )
    extra = LayeredRedactor(Redactor([_LOADED]), extra=Redactor(["internal-host"]))
    assert extra.redact_bytes(data) == (
        b"\xff " + REDACTED_SECRET.encode() + b" " + REDACTED_SECRET.encode()
    )


def test_a_pattern_that_does_not_compile_is_skipped() -> None:
    redactor = _redactor()
    redactor.use(
        RedactionConfig(
            entropy=False,
            patterns=(
                RedactionPattern(name="broken", regex="("),
                RedactionPattern(name="ticket", regex=r"TKT-\d+"),
            ),
        )
    )
    assert redactor.redact("TKT-12 (", payload=True) == "[REDACTED:ticket] ("
