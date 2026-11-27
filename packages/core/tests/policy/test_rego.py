"""Rego export agrees with CEL on the expressions it can translate."""

from __future__ import annotations

from evaluation_helpers import quickstart

from agenttrust_core.models.base import JsonValue
from agenttrust_core.models.config.policy import PolicySetFile, PolicySpec
from agenttrust_core.models.enums import PolicyAction, PolicyScope, Severity
from agenttrust_core.policy.cel import compile_expression, evaluate
from agenttrust_core.policy.packages import PACKAGES, load_package
from agenttrust_core.policy.rego import translate, translated_violation


def _context(env: dict[str, JsonValue], raw: dict[str, JsonValue]) -> dict[str, JsonValue]:
    context = dict(raw)
    if "env" not in context:
        context["env"] = dict(env)
    return context


def test_built_in_packages_translate_and_match_cel() -> None:
    for name in PACKAGES:
        model = load_package(name)
        translation = translate(model)
        assert translation.unsupported == ()
        assert f"# policy_set: {name}" in translation.source
        assert "default deny := set()" in translation.source
        for policy in model.policies:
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
