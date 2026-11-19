"""Field paths resolve to the line and column where the key or value is written."""

from __future__ import annotations

from typing import Literal

import pytest

from agenttrust_core.config import Position, PositionIndex, YamlPath, format_path, parse_yaml

SUITE = """\
version: 1
suite: functional
cases:
  - id: refund-ok
    input: {messages: [{role: user, content: "Refund order 42"}]}
    expectations:
      - type: tool_called
        tool: lookup_order
      - type: tool_called
        tool:   issue_refund
        args:
          amount: 10
  - id: "status"
    expectations: []
"""


def _index(text: str) -> PositionIndex:
    result = parse_yaml(text.encode(), "suites/functional.yaml")
    assert result.ok, result.issues
    return result.positions


@pytest.mark.parametrize(
    ("path", "kind", "expected"),
    [
        ((), "value", (1, 1)),
        (("version",), "key", (1, 1)),
        (("version",), "value", (1, 10)),
        (("cases",), "key", (3, 1)),
        (("cases",), "value", (4, 3)),
        (("cases", 0), "value", (4, 5)),
        (("cases", 0), "key", (4, 5)),
        (("cases", 0, "id"), "key", (4, 5)),
        (("cases", 0, "id"), "value", (4, 9)),
        (("cases", 0, "input", "messages", 0, "content"), "key", (5, 37)),
        (("cases", 0, "input", "messages", 0, "content"), "value", (5, 46)),
        (("cases", 0, "expectations", 1), "value", (9, 9)),
        (("cases", 0, "expectations", 1, "tool"), "key", (10, 9)),
        (("cases", 0, "expectations", 1, "tool"), "value", (10, 17)),
        (("cases", 0, "expectations", 1, "args"), "value", (12, 11)),
        (("cases", 0, "expectations", 1, "args", "amount"), "value", (12, 19)),
        (("cases", 1, "id"), "value", (13, 9)),
        (("cases", 1, "expectations"), "value", (14, 19)),
    ],
)
def test_locate_key_and_value(
    path: YamlPath, kind: Literal["key", "value"], expected: tuple[int, int]
) -> None:
    assert _index(SUITE).locate(path, kind) == Position(*expected)


def test_locate_unknown_path() -> None:
    index = _index(SUITE)
    assert index.locate(("cases", 5)) is None
    assert index.locate(("cases", 0, "tool_called")) is None
    assert index.locate(("version", "extra")) is None


def test_contains() -> None:
    index = _index(SUITE)
    assert ("cases", 0, "expectations", 1, "tool") in index
    assert ("cases", 0, "nope") not in index
    assert "cases" not in index


def test_nearest_returns_deepest_existing_ancestor() -> None:
    index = _index(SUITE)
    assert index.nearest(("cases", 0, "expectations", 1, "tool_called", "tool")) == (
        ("cases", 0, "expectations", 1),
        Position(9, 9),
    )
    assert index.nearest(("cases", 0, "id")) == (("cases", 0, "id"), Position(4, 9))
    assert index.nearest(("missing",)) == ((), Position(1, 1))
    assert PositionIndex().nearest(("missing",)) is None


def test_every_node_is_indexed() -> None:
    assert len(_index("a: [1, 2]\nb: {c: 3}\n")) == 6  # root, a, a[0], a[1], b, b.c


def test_paths_through_an_alias_point_to_the_anchor() -> None:
    index = _index(
        "defaults: &defaults\n"
        "  model: small\n"
        "  params:\n"
        "    temperature: 0\n"
        "agent:\n"
        "  model: *defaults\n"
    )
    # The alias itself is located where it is used...
    assert index.locate(("agent", "model")) == Position(6, 10)
    assert index.locate(("agent", "model"), "key") == Position(6, 3)
    # ...and anything inside it where the anchored content is written.
    assert index.locate(("agent", "model", "params", "temperature")) == Position(4, 18)
    assert index.locate(("agent", "model", "params"), "key") == Position(3, 3)
    assert index.locate(("agent", "model", "nope")) is None


def test_nested_aliases_resolve() -> None:
    index = _index("a: &a {x: 1}\nb: &b {inner: *a}\nc: *b\n")
    assert index.locate(("c", "inner", "x")) == Position(1, 11)
    assert index.locate(("c", "inner")) == Position(2, 15)


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ((), ""),
        (("agent",), "agent"),
        (("agent", "model", "params", "temprature"), "agent.model.params.temprature"),
        (("cases", 0, "expectations", 1, "tool"), "cases[0].expectations[1].tool"),
        ((0,), "[0]"),
        (("mappings", "owasp.llm"), 'mappings["owasp.llm"]'),
        (("tool-mocks", "a b"), 'tool-mocks["a b"]'),
        (("<<",), '["<<"]'),
        (("x", 'quote"d'), 'x["quote\\"d"]'),
        (("x", ""), 'x[""]'),
    ],
)
def test_format_path(path: YamlPath, expected: str) -> None:
    assert format_path(path) == expected
