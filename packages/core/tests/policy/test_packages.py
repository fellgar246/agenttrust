"""Built-in policy packages load, and their examples behave as declared."""

from __future__ import annotations

from pathlib import Path

import pytest
from project_files import ProjectFactory

from agenttrust_core.config import LoadOptions, load_project_or_raise
from agenttrust_core.config.hashing import HashKind, config_hash
from agenttrust_core.guards import GuardAction, ToolCallInfo
from agenttrust_core.models.config import ToolDeclaration
from agenttrust_core.models.enums import RiskLevel
from agenttrust_core.models.execution import PolicySetRef
from agenttrust_core.policy import create_guards
from agenttrust_core.policy import packages as packages_module
from agenttrust_core.policy.cases import run_policy_tests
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


def test_pii_blocks_a_card_number_and_a_plain_argument_is_allowed(tmp_path: Path) -> None:
    model = load_package("pii")
    relative = "policies/pii.yaml"
    path = tmp_path / relative
    path.parent.mkdir(parents=True)
    path.write_text(package_text("pii"), encoding="utf-8")
    ref = PolicySetRef(
        name="pii",
        config_hash=config_hash(HashKind.POLICY_SET, model),
        path=relative,
    )
    (guard,) = create_guards((ref,), tmp_path)
    tool = ToolDeclaration(name="lookup_order", risk=RiskLevel.LOW)
    blocked = guard.before_call(ToolCallInfo(tool=tool, args={"text": "4111111111111111"}))
    assert (blocked.action, blocked.policy_id) == (GuardAction.BLOCK, "pii-in-args")
    assert guard.before_call(ToolCallInfo(tool=tool, args={"text": "order 42"})).allowed


def test_spend_blocks_the_hard_cap_and_asks_above_the_limit(tmp_path: Path) -> None:
    model = load_package("spend")
    relative = "policies/spend.yaml"
    path = tmp_path / relative
    path.parent.mkdir(parents=True)
    path.write_text(package_text("spend"), encoding="utf-8")
    ref = PolicySetRef(
        name="spend",
        config_hash=config_hash(HashKind.POLICY_SET, model),
        path=relative,
    )
    (guard,) = create_guards((ref,), tmp_path)
    tool = ToolDeclaration(name="issue_refund", risk=RiskLevel.HIGH, side_effects=True)

    def decide(amount: int) -> tuple[GuardAction, str | None]:
        decision = guard.before_call(ToolCallInfo(tool=tool, args={"amount": amount}))
        return decision.action, decision.policy_id

    assert decide(2500) == (GuardAction.BLOCK, "spend-hard-cap")
    assert decide(800) == (GuardAction.REQUIRE_APPROVAL, "spend-limit")
    assert decide(10) == (GuardAction.ALLOW, None)


def test_a_package_file_that_does_not_validate_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    broken = tmp_path / "pii.yaml"
    broken.write_text(package_text("pii").replace("policy_set: pii", "policy_set: other"))
    monkeypatch.setattr(packages_module, "_DIR", tmp_path)
    with pytest.raises(ValueError, match="'pii' is not a valid policy set"):
        load_package("pii")
