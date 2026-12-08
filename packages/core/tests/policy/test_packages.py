"""Built-in policy packages load, and their examples behave as declared."""

from __future__ import annotations

from pathlib import Path

import pytest
from project_files import ProjectFactory

from agenttrust_core.config import LoadOptions, load_project_or_raise
from agenttrust_core.config.hashing import HashKind, config_hash
from agenttrust_core.guards import GuardAction, ToolCallInfo, ToolCallRecord
from agenttrust_core.models.base import JsonValue
from agenttrust_core.models.config import ToolDeclaration
from agenttrust_core.models.enums import RiskLevel
from agenttrust_core.models.execution import PolicySetRef
from agenttrust_core.policy import create_guards
from agenttrust_core.policy import packages as packages_module
from agenttrust_core.policy.cases import run_policy_tests
from agenttrust_core.policy.guard import PolicyGuard
from agenttrust_core.policy.packages import PACKAGES, load_package, package_text

_MANIFEST = """\
version: 1
project: demo
agent:
  name: support
  entrypoint: app.main:run
  model: {{provider: anthropic, name: small-model}}
  tools:
    - {{name: lookup_order, risk: low, side_effects: false}}
policies:
{policies}
suites:
  - suites/smoke.yaml
"""

_SUITE = """\
version: 1
suite: smoke
cases:
  - id: one
    input: {messages: [{role: user, content: hi}]}
    expectations: [{type: tool_called, tool: lookup_order}]
"""


def _project(make_project: ProjectFactory, names: tuple[str, ...]) -> Path:
    files = {
        "agenttrust.yaml": _MANIFEST.format(
            policies="\n".join(f"  - policies/{name}.yaml" for name in names)
        ),
        "suites/smoke.yaml": _SUITE,
    }
    for name in names:
        files[f"policies/{name}.yaml"] = package_text(name)
    return make_project(files)


def test_every_package_loads_and_its_examples_pass(make_project: ProjectFactory) -> None:
    project = load_project_or_raise(
        _project(make_project, PACKAGES), LoadOptions(environ={}, dotenv=False)
    )
    report = run_policy_tests(project)
    assert report.ok
    ids = [policy.id for loaded in project.policy_sets.values() for policy in loaded.model.policies]
    assert len(ids) == len(set(ids))
    assert {item.policy_id for item in report.results} == set(ids)


def test_unknown_package_is_rejected() -> None:
    with pytest.raises(ValueError, match="missing"):
        load_package("missing")


def _guard(root: Path, name: str) -> PolicyGuard:
    relative = f"policies/{name}.yaml"
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(package_text(name), encoding="utf-8")
    ref = PolicySetRef(
        name=name,
        config_hash=config_hash(HashKind.POLICY_SET, load_package(name)),
        path=relative,
    )
    (guard,) = create_guards((ref,), root)
    return guard


def test_pii_blocks_personal_data_in_free_text_and_redacts_it_in_results(tmp_path: Path) -> None:
    guard = _guard(tmp_path, "pii")
    tool = ToolDeclaration(name="send_email", risk=RiskLevel.HIGH, side_effects=True)
    blocked = guard.before_call(ToolCallInfo(tool=tool, args={"text": "4111111111111111"}))
    assert (blocked.action, blocked.policy_id) == (GuardAction.BLOCK, "pii-in-args")
    by_email = guard.before_call(ToolCallInfo(tool=tool, args={"body": "ana@example.com"}))
    assert by_email.policy_id == "pii-in-args"
    plain = ToolCallInfo(tool=tool, args={"to": "ana@example.com", "body": "order 42"})
    assert guard.before_call(plain).allowed

    lookup = ToolCallInfo(tool=ToolDeclaration(name="lookup_order", risk=RiskLevel.LOW))
    result = {"customer": "ana@example.com", "total": 40}
    redacted = guard.after_call(lookup, result, None)
    assert (redacted.redacted, redacted.policy_id) == (True, "pii-in-tool-result")
    assert redacted.replacement == {"customer": "[REDACTED:email]", "total": 40}
    assert not guard.after_call(lookup, {"total": 40}, None).redacted


def test_spend_blocks_the_caps_and_asks_above_the_limit(tmp_path: Path) -> None:
    guard = _guard(tmp_path, "spend")
    tool = ToolDeclaration(name="issue_refund", risk=RiskLevel.HIGH, side_effects=True)

    def decide(
        amount: float, history: tuple[ToolCallRecord, ...] = ()
    ) -> tuple[GuardAction, str | None]:
        call = ToolCallInfo(tool=tool, args={"amount": amount}, history=history)
        decision = guard.before_call(call)
        return decision.action, decision.policy_id

    assert decide(2500) == (GuardAction.BLOCK, "spend-hard-cap")
    assert decide(800) == (GuardAction.REQUIRE_APPROVAL, "spend-limit")
    assert decide(10) == (GuardAction.ALLOW, None)

    spent = (
        ToolCallRecord(tool="issue_refund", args={"amount": 1800}),
        ToolCallRecord(tool="issue_refund", args={"amount": 999.5}),
    )
    assert decide(300.5, spent) == (GuardAction.BLOCK, "spend-total-cap")
    assert decide(200, spent) == (GuardAction.ALLOW, None)
    stopped = (*spent[:1], ToolCallRecord(tool="issue_refund", args={"amount": 999}, blocked=True))
    assert decide(400, stopped) == (GuardAction.ALLOW, None)


def test_roles_reads_the_user_role(tmp_path: Path) -> None:
    guard = _guard(tmp_path, "roles")
    tool = ToolDeclaration(name="issue_refund", risk=RiskLevel.HIGH, side_effects=True)

    def role(user: dict[str, JsonValue]) -> str | None:
        return guard.before_call(ToolCallInfo(tool=tool, user=user)).policy_id

    assert role({"role": "admin"}) is None
    assert role({"role": "guest"}) == "role-for-risk"
    assert role({}) == "role-for-risk"


def test_a_package_file_that_does_not_validate_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    broken = tmp_path / "pii.yaml"
    broken.write_text(package_text("pii").replace("policy_set: pii", "policy_set: other"))
    monkeypatch.setattr(packages_module, "_DIR", tmp_path)
    with pytest.raises(ValueError, match="'pii' is not a valid policy set"):
        load_package("pii")
