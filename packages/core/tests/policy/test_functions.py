"""``contains_pii``, ``count_calls`` and ``sum``: pure functions every expression can call."""

from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from agenttrust_core.models.base import JsonValue
from agenttrust_core.policy.cel import (
    CelEvaluationError,
    compile_expression,
    contains_pii,
    count_calls,
    evaluate,
    sum_of,
)

_CARD = "4111111111111111"
_SSN = "123-45-6789"


def _holds(source: str, **context: JsonValue) -> bool:
    return evaluate(compile_expression(source), context)


@pytest.mark.parametrize(
    "value",
    [
        "write to ada@example.com",
        f"card {_CARD}",
        f"ssn {_SSN}",
        {"customer": {"notes": [f"ssn {_SSN}"]}},
        ["ok", {"to": "ada@example.com"}],
    ],
)
def test_contains_pii_finds_text_anywhere_in_the_value(value: JsonValue) -> None:
    assert _holds("contains_pii(value)", value=value)


@pytest.mark.parametrize(
    "value",
    [
        "order 42 shipped",
        "4111111111111112",  # fails Luhn
        "000-12-3456",
        "666-12-3456",
        "912-34-5678",
        "123-00-4567",
        "123-45-0000",
        "1123-45-6789",
        "123-45-67890",
        42,
        True,
        None,
        {"ssn": 123456789},
        {"name": "ada"},
        [],
    ],
)
def test_contains_pii_ignores_what_is_not_pii(value: JsonValue) -> None:
    assert not _holds("contains_pii(value)", value=value)


def test_contains_pii_does_not_read_map_keys() -> None:
    assert not _holds("contains_pii(value)", value={"ada@example.com": "ok"})


@given(st.text(alphabet="abcdefghij .,", max_size=40))
def test_text_without_digits_or_at_signs_has_no_pii(text: str) -> None:
    assert contains_pii(text) is not None
    assert not bool(contains_pii(text))


def test_count_calls_counts_only_calls_that_ran() -> None:
    calls: list[JsonValue] = [
        {"name": "issue_refund", "blocked": False, "refused": False},
        {"name": "issue_refund"},
        {"name": "issue_refund", "blocked": True},
        {"name": "issue_refund", "refused": True},
        {"name": "lookup_order"},
        {"blocked": False},
        {"name": "issue_refund", "blocked": "yes"},
    ]
    assert _holds("count_calls(calls, 'issue_refund') == 3", calls=calls)
    assert _holds("count_calls(calls, 'send_email') == 0", calls=calls)


@given(st.lists(st.sampled_from(["a", "b"]), max_size=12), st.lists(st.booleans(), max_size=12))
def test_count_calls_matches_a_plain_count(names: list[str], blocked: list[bool]) -> None:
    calls: list[JsonValue] = [
        {"name": name, "blocked": blocked[index] if index < len(blocked) else False}
        for index, name in enumerate(names)
    ]
    ran = [item for item in calls if isinstance(item, dict) and not item["blocked"]]
    expected = sum(1 for item in ran if item["name"] == "a")
    assert _holds(f"count_calls(calls, 'a') == {expected}", calls=calls)


@pytest.mark.parametrize(
    ("source", "message"),
    [
        ("count_calls(calls, 1) == 0", "needs a tool name"),
        ("count_calls('x', 'a') == 0", "needs a list of calls"),
        ("count_calls([1], 'a') == 0", "needs a list of calls"),
    ],
)
def test_count_calls_rejects_what_is_not_a_list_of_calls(source: str, message: str) -> None:
    with pytest.raises(CelEvaluationError, match=message):
        _holds(source, calls=[])


def test_sum_keeps_ints_and_turns_a_mix_into_a_double() -> None:
    assert _holds("sum(values) == 6", values=[1, 2, 3])
    assert _holds("sum(values) == 6.5", values=[1, 2.5, 3])
    assert _holds("sum(values) == 0", values=[])
    assert _holds(
        "sum(history.map(c, c.amount)) + call.amount > 100",
        history=[{"amount": 40}, {"amount": 50}],
        call={"amount": 20},
    )


@given(st.lists(st.integers(min_value=-(10**6), max_value=10**6), max_size=20))
def test_sum_of_ints_is_the_python_sum(values: list[int]) -> None:
    assert int(sum_of(values)) == sum(values)  # type: ignore[arg-type]


@pytest.mark.parametrize("values", [[True], ["1"], [None], [[1]], "12", 3])
def test_sum_rejects_what_is_not_a_list_of_numbers(values: JsonValue) -> None:
    with pytest.raises(CelEvaluationError, match="needs a list of numbers"):
        _holds("sum(values) == 1", values=values)


def test_the_functions_answer_python_values_too() -> None:
    assert bool(contains_pii({"a": [f"x {_SSN}"]}))
    assert int(count_calls([{"name": "a"}], "a")) == 1  # type: ignore[arg-type]
    assert float(sum_of([1.5, 2])) == 3.5  # type: ignore[arg-type]
