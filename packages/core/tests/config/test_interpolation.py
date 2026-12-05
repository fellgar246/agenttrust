"""``${…}`` references: grammar, resolution modes and secret handling."""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import SecretStr

from agenttrust_core.config import (
    Interpolation,
    ResolveMode,
    SecretRegistry,
    interpolate,
    is_secret_name,
    parse_yaml,
)


def _run(
    text: str, environ: dict[str, str] | None = None, mode: ResolveMode = ResolveMode.STRICT
) -> Interpolation:
    parsed = parse_yaml(text.encode(), "agenttrust.yaml")
    assert parsed.ok, parsed.issues
    return interpolate(
        parsed.tree,
        file="agenttrust.yaml",
        positions=parsed.positions,
        environ=environ or {},
        mode=mode,
    )


def _value(raw: str, environ: dict[str, str] | None = None) -> Any:
    # Under agent, so a secret reference is resolved here and not refused.
    result = _run(f"agent:\n  name: '{raw}'\n", environ)
    assert result.issues == (), result.issues
    return result.tree["agent"]["name"]


@pytest.mark.parametrize(
    ("raw", "environ", "expected"),
    [
        ("${A}", {"A": "1"}, "1"),
        ("${A:-x}", {}, "x"),
        ("${A:-x}", {"A": "set"}, "set"),
        ("${A:-}", {}, ""),
        ("${A:-a b:c}", {}, "a b:c"),
        ("${secret:K}", {"K": "s3cr3t"}, "s3cr3t"),
        ("$${A}", {"A": "1"}, "${A}"),
        ("pre-$${A}-${A}", {"A": "1"}, "pre-${A}-1"),
        ("${A}/${B}", {"A": "x", "B": "y"}, "x/y"),
        ("$A and $ and $$", {"A": "1"}, "$A and $ and $$"),
        ("${A}", {"A": "${B}"}, "${B}"),  # resolved values are never expanded again
        ("no references", {}, "no references"),
    ],
)
def test_interpolation_grammar(raw: str, environ: dict[str, str], expected: str) -> None:
    assert _value(raw, environ) == expected


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        ("${a-b}", "invalid variable reference"),
        ("${}", "invalid variable reference"),
        ("${secret:}", "invalid variable reference"),
        ("${1A}", "invalid variable reference"),
        ("${A", "'${' is not closed with '}'"),
        ("${A:-${B}}", "a default value cannot contain another reference"),
    ],
)
def test_invalid_syntax(raw: str, message: str) -> None:
    result = _run(f"agent:\n  name: '{raw}'\n", {"A": "1", "B": "2"})
    assert [(i.code, i.severity, i.message) for i in result.issues] == [
        ("CFG-011", "error", message)
    ]
    issue = result.issues[0]
    assert (issue.path, issue.line, issue.column) == ("agent.name", 2, 9)
    assert issue.suggestion is not None
    assert "${NAME:-default}" in issue.suggestion
    assert result.tree["agent"]["name"] == raw  # left as written


def test_variable_uses_are_recorded() -> None:
    result = _run("a: ${A}\nb: ['${B:-d}', 'x ${A}']\n", {"A": "1"})
    uses = [(u.name, u.source, u.value, u.path, u.secret) for u in result.variables]
    assert uses == [
        ("A", "env", "1", "a", False),
        ("B", "default", "d", "b[0]", False),
        ("A", "env", "1", "b[1]", False),
    ]
    assert all(use.file == "agenttrust.yaml" for use in result.variables)
    assert result.sources == {("a",): "${A}", ("b", 0): "${B:-d}", ("b", 1): "x ${A}"}


def test_secrets_by_syntax_and_by_name_never_keep_their_value() -> None:
    environ = {"K": "explicit-secret", "OPENAI_API_KEY": "named-secret", "REGION": "eu"}
    result = _run("a: ${secret:K}\nb: ${OPENAI_API_KEY}\nc: ${REGION}\n", environ)
    assert [(u.name, u.secret, u.value) for u in result.variables] == [
        ("K", True, None),
        ("OPENAI_API_KEY", True, None),
        ("REGION", False, "eu"),
    ]
    assert "explicit-secret" in result.secrets
    assert "named-secret" in result.secrets
    assert "eu" not in result.secrets
    assert result.tree == {"a": "explicit-secret", "b": "named-secret", "c": "eu"}


def test_secret_default_values_are_registered() -> None:
    result = _run("a: ${DB_PASSWORD:-local-dev}\n")
    assert result.variables[0].secret
    assert result.variables[0].value is None
    assert "local-dev" in result.secrets


def test_keys_and_non_string_values_are_not_interpolated() -> None:
    result = _run("'${A}': 1\nn: 3\nflag: true\nnothing: null\n", {"A": "x"})
    assert result.tree == {"${A}": 1, "n": 3, "flag": True, "nothing": None}
    assert result.variables == ()


def test_input_tree_is_not_modified() -> None:
    parsed = parse_yaml(b"base: &b {name: '${A}'}\nother: *b\n", "agenttrust.yaml")
    original = repr(parsed.tree)
    result = interpolate(
        parsed.tree, file="agenttrust.yaml", positions=parsed.positions, environ={"A": "x"}
    )
    assert repr(parsed.tree) == original
    assert result.tree == {"base": {"name": "x"}, "other": {"name": "x"}}


def test_unset_variable_is_an_error_in_strict_mode() -> None:
    result = _run("defaults:\n  budget_usd: ${BUDGET}\n")
    issue = result.issues[0]
    assert (issue.code, issue.severity, issue.path, issue.line) == (
        "CFG-012",
        "error",
        "defaults.budget_usd",
        2,
    )
    assert issue.message == "variable 'BUDGET' is not set"
    assert result.unresolved == {("defaults", "budget_usd")}
    assert result.variables[0].source == "unresolved"
    assert result.variables[0].value is None
    assert result.tree["defaults"]["budget_usd"] == "${BUDGET}"


def test_unset_variable_is_a_warning_in_lenient_mode() -> None:
    result = _run("a: ${A}\n", mode=ResolveMode.LENIENT)
    assert [(i.code, i.severity) for i in result.issues] == [("CFG-012", "warning")]


def test_off_mode_leaves_references_as_written() -> None:
    result = _run("a: ${A}\nb: $${B}\n", {"A": "1"}, mode=ResolveMode.OFF)
    assert result.tree == {"a": "${A}", "b": "$${B}"}
    assert result.variables == ()
    assert result.issues == ()


@pytest.mark.parametrize(
    ("name", "secret"),
    [
        ("OPENAI_API_KEY", True),
        ("github_token", True),
        ("CLIENT_SECRET", True),
        ("DB_PASSWORD", True),
        ("LDAP_PASSWD", True),
        ("GCP_CREDENTIALS", True),
        ("PRIVATE_URL", True),
        ("AUTH_HEADER", True),
        ("REGION", False),
        ("MODEL_NAME", False),
        ("BUDGET_USD", False),
    ],
)
def test_is_secret_name(name: str, secret: bool) -> None:
    assert is_secret_name(name) is secret


def test_secret_registry() -> None:
    registry = SecretRegistry()
    registry.add("TOKEN", SecretStr("value-1"))
    registry.add("EMPTY", SecretStr(""))
    assert registry.names() == ("TOKEN",)
    assert list(registry.values()) == ["value-1"]
    assert "value-1" in registry
    assert "other" not in registry
    assert 42 not in registry
    assert len(registry) == 1
    assert "value-1" not in repr(registry)
    assert "TOKEN" in repr(registry)
