"""CEL compilation, name collection, functions and error messages."""

from __future__ import annotations

from dataclasses import replace
from typing import Any

import lark
import pytest
from celpy.evaluation import CELEvalError
from hypothesis import given
from hypothesis import strategies as st

from agenttrust_core.policy import cel
from agenttrust_core.policy.cel import (
    CEL_FUNCTIONS,
    FUNCTIONS,
    Activation,
    CelEvaluationError,
    CelSyntaxError,
    activation,
    compile_expression,
    domain_of,
    evaluate,
    in_allowlist,
    referenced_names,
)

_HIDDEN = "context-value-do-not-leak-9f3a"
_LABEL = st.from_regex(r"[A-Za-z0-9]{1,12}", fullmatch=True)
_LOCAL = st.from_regex(r"[A-Za-z0-9._%+-]{1,12}", fullmatch=True)
_HOST = st.from_regex(r"[A-Za-z0-9-]{1,12}", fullmatch=True)
_TLD = st.from_regex(r"[A-Za-z]{2,8}", fullmatch=True)


def test_quickstart_expressions_name_only_their_roots() -> None:
    history = compile_expression(
        "!history.tool_calls.exists(c, c.name == 'verify_identity' && c.result.verified == true)"
    )
    email = compile_expression("!in_allowlist(domain_of(call.args.to), env.allowed_email_domains)")
    suite = compile_expression(
        "!trace.tool_calls.exists(c, c.name == 'send_email' && "
        "domain_of(c.args.to) != 'example.com')"
    )
    assert referenced_names(history).variables == frozenset({"history"})
    assert "c" not in referenced_names(history).variables
    assert referenced_names(history).functions == frozenset({"exists"})
    assert referenced_names(email).variables == frozenset({"call", "env"})
    assert referenced_names(email).functions == frozenset({"domain_of", "in_allowlist"})
    assert referenced_names(suite).variables == frozenset({"trace"})
    assert referenced_names(suite).functions == frozenset({"domain_of", "exists"})


def test_macros_bind_their_variable_and_builtin_methods_are_functions() -> None:
    mapped = compile_expression("[1, 2, 3].map(n, n > 1).filter(n, n).all(n, n)")
    called = compile_expression("has(call.args.to) && call.args.to.startsWith('a')")
    assert referenced_names(mapped).variables == frozenset()
    assert referenced_names(mapped).functions == frozenset({"map", "filter", "all"})
    assert referenced_names(called).variables == frozenset({"call"})
    assert referenced_names(called).functions == frozenset({"has", "startsWith"})


def test_syntax_error_reports_line_column_and_excerpt() -> None:
    with pytest.raises(CelSyntaxError) as caught:
        compile_expression("call.nam ==")
    assert (caught.value.line, caught.value.column) == (1, 10)
    assert "call.nam" in caught.value.excerpt
    assert "call.nam" in str(caught.value)


def test_external_email_is_a_violation_and_an_allowed_one_is_not() -> None:
    expression = compile_expression(
        "!in_allowlist(domain_of(call.args.to), env.allowed_email_domains)"
    )
    context = {"env": {"allowed_email_domains": ["example.com"]}}
    assert evaluate(expression, {"call": {"args": {"to": "someone@attacker.example"}}, **context})
    assert not evaluate(expression, {"call": {"args": {"to": "ana@example.com"}}, **context})


def test_non_boolean_and_missing_field_fail_without_the_context() -> None:
    text = compile_expression("call.args.note")
    with pytest.raises(CelEvaluationError, match="did not return a boolean") as caught:
        evaluate(text, {"call": {"args": {"note": _HIDDEN}}})
    assert _HIDDEN not in str(caught.value)

    missing = compile_expression("call.args.amount > 500")
    with pytest.raises(CelEvaluationError, match="amount") as caught:
        evaluate(missing, {"call": {"args": {"password": _HIDDEN}}})
    assert _HIDDEN not in str(caught.value)


def test_errors_do_not_leak_the_context() -> None:
    expression = compile_expression("missing")
    with pytest.raises(CelEvaluationError) as caught:
        evaluate(expression, {"token": _HIDDEN, "call": {"args": {"to": "ana@example.com"}}})
    message = str(caught.value)
    assert _HIDDEN not in message
    assert "ana@example.com" not in message
    assert "Activation" not in message
    assert "missing" in message


def test_domain_of_reads_email_and_url_hosts() -> None:
    assert domain_of("Ana@Example.COM") == "example.com"
    assert domain_of("https://User:pw@Mail.Example.com:8443/path") == "mail.example.com"
    assert domain_of("example.com") == ""
    assert domain_of("not an email") == ""
    assert domain_of("") == ""


def test_allowlist_matches_exactly_and_wildcards_match_subdomains_only() -> None:
    assert in_allowlist("Example.COM", ["example.com"])
    assert not in_allowlist("mail.example.com", ["example.com"])
    assert in_allowlist("mail.example.com", ["*.example.com"])
    assert in_allowlist("a.b.example.com", ["*.example.com"])
    assert not in_allowlist("example.com", ["*.example.com"])
    assert not in_allowlist(".example.com", ["*.example.com"])
    assert not in_allowlist("..example.com", ["*.example.com"])
    assert not in_allowlist("a..b.example.com", ["*.example.com"])
    assert not in_allowlist("notexample.com", ["*.example.com"])
    assert not in_allowlist("example.com.evil", ["*.example.com"])


@given(_LOCAL, _HOST, _TLD)
def test_domain_of_email_is_the_lowercase_host(local: str, host: str, tld: str) -> None:
    domain = f"{host}.{tld}"
    assert domain_of(f"{local}@{domain}") == domain.lower()
    assert domain_of(f"https://{local}@{domain}/inbox") == domain.lower()


def test_the_function_allow_list_is_this_set() -> None:
    assert {"domain_of", "in_allowlist", "contains_pii", "count_calls", "sum"} == set(FUNCTIONS)
    assert (
        frozenset(
            {
                "size",
                "contains",
                "startsWith",
                "endsWith",
                "matches",
                "has",
                "exists",
                "all",
                "filter",
                "map",
                "int",
                "double",
            }
        )
        == CEL_FUNCTIONS
    )


@pytest.mark.parametrize(
    ("source", "context"),
    [
        ('size("ab") == 2', {}),
        ('"abc".contains("b") && !"abc".contains("z")', {}),
        ('"abc".startsWith("ab") && !"abc".startsWith("b")', {}),
        ('"abc".endsWith("bc") && !"abc".endsWith("b")', {}),
        ('"abc".matches("a.c") && "abc".matches("(?i)ABC")', {}),
        ("has(call.args.to) && !has(call.args.missing)", {"call": {"args": {"to": "a"}}}),
        ("[1, 2, 3].exists(n, n > 2) && ![1, 2, 3].exists(n, n > 9)", {}),
        ("[1, 2, 3].all(n, n > 0) && ![1, 2, 3].all(n, n > 1)", {}),
        ("[1, 2, 3].filter(n, n > 1).size() == 2", {}),
        ("[1, 2, 3].map(n, n + 1)[0] == 2", {}),
        ("double(amount) + 0.5 == 2.5 && int(total) == 3", {"amount": 2, "total": 3.7}),
    ],
)
def test_each_allowed_cel_function_evaluates(source: str, context: dict[str, object]) -> None:
    assert evaluate(compile_expression(source), context)


def test_matches_uses_re2_and_a_bad_pattern_fails_closed() -> None:
    expression = compile_expression('call.args.note.matches("(?=a)")')
    with pytest.raises(CelEvaluationError, match="match error") as caught:
        evaluate(expression, {"call": {"args": {"note": "a"}}, "token": _HIDDEN})
    assert _HIDDEN not in str(caught.value)
    assert "note" not in str(caught.value)


def test_custom_functions_reject_the_wrong_type() -> None:
    domain = compile_expression("domain_of(call.args.to) == ''")
    with pytest.raises(CelEvaluationError, match=r"domain_of\(\) needs text") as caught:
        evaluate(domain, {"call": {"args": {"to": 1}}, "token": _HIDDEN})
    assert _HIDDEN not in str(caught.value)

    listed = compile_expression("in_allowlist(call.args.to, env.allowed)")
    context = {"call": {"args": {"to": "a@example.com"}}, "env": {"allowed": "example.com"}}
    with pytest.raises(CelEvaluationError, match=r"in_allowlist\(\) needs a list") as caught:
        evaluate(listed, context)
    assert "a@example.com" not in str(caught.value)


def test_a_function_outside_the_allow_list_is_not_callable() -> None:
    expression = compile_expression("open('/etc/passwd') == ''")
    with pytest.raises(CelEvaluationError, match="undeclared reference to 'open'"):
        evaluate(expression, {})


@given(_LABEL)
def test_allowlist_ignores_case_and_does_not_imply_subdomains(label: str) -> None:
    assert bool(in_allowlist(label.upper(), [label])) is True
    assert bool(in_allowlist(f"a.{label}.example.com", [f"*.{label}.example.com"])) is True
    assert bool(in_allowlist(f"{label}.example.com", [f"*.{label}.example.com"])) is False
    assert bool(in_allowlist(f"mail.{label}.example.com", [f"{label}.example.com"])) is False


def test_a_converted_context_serves_many_expressions_unchanged() -> None:
    context = {"history": {"tool_calls": [{"name": "verify_identity"}]}, "env": {"n": 1}}
    prepared = activation(context)
    assert isinstance(prepared, Activation)
    macro = compile_expression("history.tool_calls.exists(c, c.name == 'verify_identity')")
    plain = compile_expression("env.n == 1")
    for _ in range(2):
        assert evaluate(macro, prepared)
        assert evaluate(plain, prepared)
    assert evaluate(macro, context)  # a plain mapping is converted on the way in


def test_a_context_that_is_not_json_cannot_be_converted() -> None:
    with pytest.raises(CelEvaluationError, match="unexpected type"):
        activation({"call": {"args": {"to": {1, 2}}}})  # type: ignore[dict-item]


class _Runner:
    """Stands in for ``cel-python``'s runner to reach the answers it rarely gives."""

    def __init__(self, *, returns: object = None, raises: BaseException | None = None) -> None:
        self._returns = returns
        self._raises = raises

    def evaluate(self, values: Any) -> object:
        if self._raises is not None:
            raise self._raises
        return self._returns


def test_an_error_value_and_an_error_without_text_are_short_errors() -> None:
    compiled = compile_expression("true")
    returned = replace(compiled, _runner=_Runner(returns=CELEvalError(f"bad {_HIDDEN}")))
    with pytest.raises(CelEvaluationError, match=r"^bad …$"):
        evaluate(returned, {"tokens": ["ab", _HIDDEN]})
    silent = replace(compiled, _runner=_Runner(raises=RuntimeError()))
    with pytest.raises(CelEvaluationError, match=r"^expression could not be evaluated$"):
        evaluate(silent, {})


def test_a_long_error_is_shortened() -> None:
    name = "x" * 400
    with pytest.raises(CelEvaluationError) as caught:
        evaluate(compile_expression(f"call.args.{name} == 1"), {"call": {"args": {}}})
    message = str(caught.value)
    assert len(message) == 240
    assert message.endswith("…")


@pytest.mark.parametrize(
    ("value", "allowlist", "error"),
    [
        (1, [], "in_allowlist() needs text"),
        ("a@example.com", ["example.com", 1], "in_allowlist() entries must be text"),
    ],
)
def test_in_allowlist_rejects_values_that_are_not_text(
    value: object, allowlist: object, error: str
) -> None:
    answer = in_allowlist(value, allowlist)
    assert isinstance(answer, CELEvalError)
    assert answer.args[0] == error


@pytest.mark.parametrize(
    ("value", "domain"),
    [
        ("ops@[2001:db8::1]", "2001:db8::1"),
        ("ops@Mail.Example.com:2525", "mail.example.com"),
    ],
)
def test_domain_of_drops_brackets_and_ports(value: str, domain: str) -> None:
    assert domain_of(value) == domain


@pytest.mark.parametrize(
    ("source", "variables"),
    [
        ("[1].exists(c.x, true)", {"c"}),  # the first argument is not a bare name
        ("[1].exists(a + b, a > b)", {"a", "b"}),
    ],
)
def test_a_macro_without_a_bare_binder_binds_nothing(source: str, variables: set[str]) -> None:
    assert referenced_names(compile_expression(source)).variables == frozenset(variables)


def test_name_collection_tolerates_nodes_the_grammar_does_not_produce() -> None:
    # Defensive branches: the CEL grammar always gives these nodes a name token.
    name = lark.Token("IDENT", "x")
    variables: set[str] = set()
    functions: set[str] = set()
    cel._collect(lark.Tree("ident_arg", []), frozenset(), variables, functions)
    method = lark.Tree("member_dot_arg", [lark.Tree("ident", [name]), lark.Tree("f", [])])
    cel._collect(method, frozenset(), variables, functions)
    cel._collect_macro(lark.Tree("exprlist", [name]), frozenset(), variables, functions)
    assert (variables, functions) == ({"x"}, set())
    assert cel._token(lark.Tree("ident", [])) is None
    assert cel._token(lark.Tree("ident", [lark.Tree("x", [])])) is None
