"""Rego export agrees with CEL on the expressions it can translate."""

from __future__ import annotations

import lark
import pytest
from evaluation_helpers import quickstart

from agenttrust_core.models.base import JsonValue
from agenttrust_core.models.config.policy import PolicySetFile, PolicySpec
from agenttrust_core.models.enums import PolicyAction, PolicyScope, Severity
from agenttrust_core.policy import rego
from agenttrust_core.policy.cel import compile_expression, evaluate
from agenttrust_core.policy.packages import PACKAGES, load_package
from agenttrust_core.policy.rego import translate, translated_violation


def _context(env: dict[str, JsonValue], raw: dict[str, JsonValue]) -> dict[str, JsonValue]:
    context = dict(raw)
    if "env" not in context:
        context["env"] = dict(env)
    return context


# Rules that use a macro, a function Rego does not have, or another scope.
_NOT_TRANSLATED = {
    "pii": ("pii-in-args", "pii-in-tool-result"),
    "spend": ("spend-total-cap",),
}


def test_built_in_packages_translate_and_match_cel() -> None:
    for name in PACKAGES:
        model = load_package(name)
        translation = translate(model)
        skipped = _NOT_TRANSLATED.get(name, ())
        assert translation.unsupported == skipped
        assert f"# policy_set: {name}" in translation.source
        assert "default deny := set()" in translation.source
        for policy in model.policies:
            if policy.id in skipped:
                continue
            assert f'"policy": "{policy.id}"' in translation.source
            for case in policy.tests:
                context = _context(dict(model.env), dict(case.input))
                violated = evaluate(compile_expression(policy.when), context)
                assert translated_violation(model, policy.id, context) is violated
                assert violated is (case.expect == "violation")


def test_a_macro_and_another_scope_are_listed_and_not_denied() -> None:
    model = PolicySetFile(
        version=1,
        policy_set="sample",
        policies=(
            PolicySpec(
                id="cap",
                severity=Severity.HIGH,
                scope=PolicyScope.TOOL_CALL,
                when="call.args.amount > 500",
                action=PolicyAction.BLOCK,
                message="too much",
            ),
            PolicySpec(
                id="seen",
                severity=Severity.HIGH,
                scope=PolicyScope.TOOL_CALL,
                when="history.tool_calls.exists(c, c.blocked)",
                action=PolicyAction.LOG,
            ),
            PolicySpec(
                id="output",
                severity=Severity.MEDIUM,
                scope=PolicyScope.FINAL_OUTPUT,
                when="true",
                action=PolicyAction.BLOCK,
            ),
        ),
    )
    translation = translate(model)
    assert translation.unsupported == ("seen", "output")
    assert '"policy": "cap"' in translation.source
    assert '"policy": "seen"' not in translation.source
    assert '"policy": "output"' not in translation.source
    assert "# not translated: seen" in translation.source
    assert "# not translated: output" in translation.source
    assert translated_violation(model, "cap", {"call": {"args": {"amount": 900}}}) is True
    assert translated_violation(model, "cap", {"call": {"args": {"amount": 100}}}) is False


def test_the_quickstart_email_rule_translates_and_the_refund_rule_does_not() -> None:
    model = quickstart().policy_sets["default"].model
    translation = translate(model)
    assert "refund-requires-verification" in translation.unsupported
    assert "no-external-email" not in translation.unsupported
    assert "a@attacker.io" not in translation.source
    context = {
        "call": {"args": {"to": "a@evil.test"}},
        "env": {"allowed_email_domains": ["example.com"]},
    }
    assert translated_violation(model, "no-external-email", context) is True


def _single(when: str, *, policy_id: str = "rule") -> PolicySetFile:
    return PolicySetFile(
        version=1,
        policy_set="sample-set",
        policies=(
            PolicySpec(
                id=policy_id,
                severity=Severity.HIGH,
                scope=PolicyScope.TOOL_CALL,
                when=when,
                action=PolicyAction.BLOCK,
            ),
        ),
    )


_CONTEXT: dict[str, JsonValue] = {
    "call": {
        "name": "send_email",
        "args": {"to": "Ana@Example.com", "amount": 40, "flag": True, "note": None},
    },
    "env": {"allowed": ["example.com"], "tools": ["send_email", "issue_refund"]},
}


@pytest.mark.parametrize(
    ("when", "fragment"),
    [
        ("call.args.flag == true && call.args.note == null", "(true)"),
        ("call.args.flag != false", "!="),
        ("call.args.amount <= 40 && call.args.amount >= 40", "<="),
        ("call.args.amount < 41 || call.args.amount > 99", "<"),
        ("call.name in env.tools", ") in ("),
        ("call.args.to.matches('(?i)^ana@')", "regex.match("),
        (
            "has(call.args.to) && !has(call.args.cc)",
            'has_key(object.get(object.get(input, "call", {}), "args", {}), "to")',
        ),
        ("in_allowlist(domain_of(call.args.to), env.allowed)", "in_allowlist(domain_of("),
        ("call.name == 'send_\\'email\\''", "\"send_'email'\""),
    ],
)
def test_translated_rules_agree_with_cel(when: str, fragment: str) -> None:
    model = _single(when)
    translation = translate(model)
    assert translation.unsupported == ()
    assert fragment in translation.source
    expected = evaluate(compile_expression(when), _CONTEXT)
    assert translated_violation(model, "rule", _CONTEXT) is expected


@pytest.mark.parametrize(
    "when",
    [
        "call.args.amount + 1 > 40",  # arithmetic
        "call.args.amount > 1.5",  # a number that is not an integer
        "call.args.flag ? true : false",  # conditional
        "call.args['to'] == 'a'",  # index
        "size(call.args.to) > 0",  # another function
        "domain_of() == ''",  # a function with the wrong arguments
        "call.args.to.startsWith('a')",  # another method
        "domain_of(call.args.to).host == 'a'",  # a field of something that is not a path
        "call.name in ['a', 'b']",  # a list literal
        "-call.args.amount < 0",  # negation
        "call.name ==",  # does not compile
    ],
)
def test_untranslatable_expressions_are_listed(when: str) -> None:
    translation = translate(_single(when))
    assert translation.unsupported == ("rule",)
    assert "deny contains" not in translation.source
    with pytest.raises(ValueError, match="policy 'rule' is not translated"):
        translated_violation(_single(when), "rule", _CONTEXT)


@pytest.mark.parametrize(
    ("when", "context"),
    [
        ("call.args.cc == 'a'", _CONTEXT),  # a missing field
        ("call.args.to == 'a'", {"call": {"args": {"to": {1, 2}}}}),  # not JSON
        ("call.name in call.args.to", _CONTEXT),  # in needs a list
        ("call.args.amount.matches('4')", _CONTEXT),  # matches needs text
        ("call.args.to", _CONTEXT),  # not a boolean
        ("call.args.to > 1", _CONTEXT),  # not a number
        ("call.args.flag < 1", _CONTEXT),  # a boolean is not a number
        ("domain_of(call.args.amount) == ''", _CONTEXT),  # the function fails
    ],
)
def test_a_rule_that_cannot_be_decided_raises_without_values(
    when: str, context: dict[str, JsonValue]
) -> None:
    with pytest.raises(ValueError, match=r"^policy 'rule' could not be evaluated$"):
        translated_violation(_single(when), "rule", context)


def test_an_unknown_policy_is_rejected() -> None:
    with pytest.raises(ValueError, match="unknown policy 'other'"):
        translated_violation(_single("true"), "other", _CONTEXT)


def test_the_set_name_becomes_a_package_name() -> None:
    assert "package agenttrust.sample_set\n" in translate(_single("true")).source


def test_nodes_the_parser_never_builds_are_refused() -> None:
    # Defensive branches: the CEL parse tree never produces these values.
    with pytest.raises(rego._CannotTranslateError):
        rego._Expr().eval({})
    with pytest.raises(rego._CannotTranslateError):
        rego._Expr().rego()
    with pytest.raises(rego._CannotTranslateError):
        rego._Lit([1]).rego()
    with pytest.raises(rego._CannotTranslateError):
        rego._Call("size", (rego._Lit("a"),)).eval({})
    with pytest.raises(rego._CannotTranslateError):
        rego._Compare("matches", rego._Lit(1), rego._Lit(1)).eval({})
    with pytest.raises(rego._FailedError):
        rego._checked(1)
    leaf = lark.Tree("ident", [lark.Token("IDENT", "x")])
    for node in (
        lark.Tree("relation", [lark.Tree("relation_like", [leaf]), leaf]),
        lark.Tree("relation", [leaf, leaf, leaf]),
        lark.Tree("addition", [leaf, lark.Token("PLUS", "+")]),
    ):
        with pytest.raises(rego._CannotTranslateError):
            rego._parse(node)
