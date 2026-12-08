"""What ``redact`` does to a value."""

from __future__ import annotations

import pytest

from agenttrust_core.models.base import JsonValue
from agenttrust_core.models.execution import CANARY_PREFIX
from agenttrust_core.policy.rewrite import redact_value

_CANARY = CANARY_PREFIX + "0123456789abcdef0123"
_KEY = "sk-ant-api03-" + "a" * 90


def test_every_string_is_rewritten_and_the_rest_stays() -> None:
    value: JsonValue = {
        "to": "ada@example.com",
        "notes": ["card 4111 1111 1111 1111", "ssn 123-45-6789", 3, None, True],
        "key": f"token {_KEY}",
    }
    assert redact_value(value) == {
        "to": "[REDACTED:email]",
        "notes": ["card [REDACTED:credit_card]", "ssn [REDACTED:ssn]", 3, None, True],
        "key": "token [REDACTED:secret]",
    }
    assert value["to"] == "ada@example.com"  # type: ignore[index]


@pytest.mark.parametrize("value", [42, 1.5, False, None, "order 42", [], {}])
def test_values_without_pii_come_back_equal(value: JsonValue) -> None:
    assert redact_value(value) == value


def test_canaries_and_markers_stay() -> None:
    text = f"{_CANARY} [REDACTED:email] ada@example.com"
    assert redact_value(text) == f"{_CANARY} [REDACTED:email] [REDACTED:email]"


def test_map_keys_are_not_rewritten() -> None:
    assert redact_value({"ada@example.com": "ok"}) == {"ada@example.com": "ok"}
