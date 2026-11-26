"""Values from agent code must be JSON; the error names the first part that is not."""

from __future__ import annotations

import json
import re
from typing import Any

import pytest
from factories import json_values
from hypothesis import given

from agenttrust._json_values import NotJsonError, json_value


@given(json_values)
def test_json_values_pass_unchanged(value: Any) -> None:
    assert json_value(value, what="data") == value
    json.dumps(json_value(value, what="data"), allow_nan=False)


def test_tuples_become_lists() -> None:
    assert json_value({"a": (1, (2, 3))}, what="data") == {"a": [1, [2, 3]]}


@pytest.mark.parametrize(
    ("value", "message"),
    [
        ({1, 2}, "data is of type set, not a JSON value"),
        (float("nan"), "data is nan, which JSON cannot represent"),
        ({"total": float("inf")}, "data['total'] is inf, which JSON cannot represent"),
        ({1: "a"}, "data has a key of type int; JSON keys are strings"),
        ({"items": [1, object()]}, "data['items'][1] is of type object, not a JSON value"),
    ],
)
def test_non_json_values_are_named(value: object, message: str) -> None:
    with pytest.raises(NotJsonError, match=re.escape(message)):
        json_value(value, what="data")


def test_deep_nesting_is_refused() -> None:
    value: list[Any] = []
    for _ in range(5000):
        value = [value]
    with pytest.raises(NotJsonError, match="data is nested too deeply"):
        json_value(value, what="data")
