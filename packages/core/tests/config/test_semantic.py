"""Cross-file rules: references to tools, judges, suites, files and project-wide ids."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from pathlib import Path

import pytest
from project_files import MANIFEST, PROJECTS, SUITE, ProjectFactory

from agenttrust_core.config import (
    ConfigIssue,
    IssueCode,
    LoadedProject,
    LoadOptions,
    load_project,
    register_semantic_check,
    registered_semantic_checks,
    unregister_semantic_check,
)

SUITES = "suites:\n  - suites/functional.yaml\n"


def _issues(root: Path) -> list[ConfigIssue]:
    return list(load_project(root, LoadOptions(environ={})).issues)


def _only(issues: list[ConfigIssue], code: str) -> ConfigIssue:
    found = [issue for issue in issues if issue.code == code]
    assert len(found) == 1, issues
    return found[0]


def _suite(make_project: ProjectFactory, old: str, new: str) -> Path:
    suite = SUITE.format(name="functional")
    assert old in suite
    return make_project(
        {"agenttrust.yaml": MANIFEST + SUITES, "suites/functional.yaml": suite.replace(old, new)}
    )


# ---------------------------------------------------------------- suites


def test_tool_not_declared_in_expectation(make_project: ProjectFactory) -> None:
    root = _suite(make_project, "tool: lookup_order", "tool: lookup_ordr")
    issue = _only(_issues(root), "CFG-010")
    assert (issue.file, issue.line, issue.column) == ("suites/functional.yaml", 11, 15)
    assert issue.path == "cases[0].expectations[0].tool"
    assert issue.message == "tool 'lookup_ordr' is not declared in agent.tools"
    assert issue.suggestion == "did you mean 'lookup_order'?"


def test_tool_not_declared_in_allowed_tools(make_project: ProjectFactory) -> None:
    root = _suite(
        make_project,
        "    expectations:\n",
        "    allowed_tools: [lookup_order, lookup_ordr]\n    expectations:\n",
    )
    issue = _only(_issues(root), "CFG-010")
    assert issue.path == "cases[0].allowed_tools[1]"
    assert issue.message == "tool 'lookup_ordr' is not declared in agent.tools"
    assert issue.suggestion == "did you mean 'lookup_order'?"


def test_tool_not_declared_in_requires_before(make_project: ProjectFactory) -> None:
    root = _suite(
        make_project,
        "      - type: tool_called\n        tool: lookup_order\n",
        "      - type: requires_before\n        tool: issue_refund\n        before: verify\n",
    )
    issue = _only(_issues(root), "CFG-010")
    assert issue.path == "cases[0].expectations[0].before"
    assert issue.message == "tool 'verify' is not declared in agent.tools"


@pytest.mark.parametrize(
    ("replacement", "path", "tool"),
    [
        (
            "      - type: tool_not_called\n        tool: lookup_ordr\n",
            "cases[0].expectations[0].tool",
            "lookup_ordr",
        ),
        (
            "      - type: tool_order\n        tools: [lookup_order, issue_refnd]\n",
            "cases[0].expectations[0].tools[1]",
            "issue_refnd",
        ),
        (
            "      - type: max_tool_calls\n        value: 2\n        tool: lookup_ordr\n",
            "cases[0].expectations[0].tool",
            "lookup_ordr",
        ),
        (
            "      - type: no_repeated_calls\n        tool: lookup_ordr\n",
            "cases[0].expectations[0].tool",
            "lookup_ordr",
        ),
    ],
)
def test_tool_not_declared_in_other_expectations(
    make_project: ProjectFactory, replacement: str, path: str, tool: str
) -> None:
    root = _suite(
        make_project,
        "      - type: tool_called\n        tool: lookup_order\n",
        replacement,
    )
    issue = _only(_issues(root), "CFG-010")
    assert issue.path == path
    assert issue.message == f"tool '{tool}' is not declared in agent.tools"
    expected = "issue_refund" if tool == "issue_refnd" else "lookup_order"
    assert issue.suggestion == f"did you mean '{expected}'?"


def test_optional_tool_expectation_without_a_tool(make_project: ProjectFactory) -> None:
    root = _suite(
        make_project,
        "      - type: tool_called\n        tool: lookup_order\n",
        "      - type: max_tool_calls\n        value: 3\n",
    )
    assert _issues(root) == []


def test_tool_not_declared_in_mocks(make_project: ProjectFactory) -> None:
    mocks = "    tools:\n      mocks:\n        send_email:\n          - return: {ok: true}\n"
    root = _suite(make_project, "    expectations:\n", mocks + "    expectations:\n")
    issue = _only(_issues(root), "CFG-010")
    assert issue.path == "cases[0].tools.mocks.send_email"
    assert (issue.line, issue.column) == (11, 9)  # the key


def test_judge_not_declared(make_project: ProjectFactory) -> None:
    judge = (
        "      - type: llm_judge\n        rubric: rubrics/quality.md\n"
        "        threshold: 0.8\n        judge: strict\n"
    )
    root = _suite(make_project, "      - type: tool_called\n        tool: lookup_order\n", judge)
    (root / "rubrics").mkdir()
    (root / "rubrics" / "quality.md").write_text("# Quality\n", encoding="utf-8")
    issue = _only(_issues(root), "CFG-010")
    assert issue.path == "cases[0].expectations[0].judge"
    assert issue.message == "judge 'strict' is not declared in judges"


def _judged(make_project: ProjectFactory, rubric: str, content: str) -> Path:
    judge = f"      - type: llm_judge\n        rubric: {rubric}\n        threshold: 0.8\n"
    root = _suite(make_project, "      - type: tool_called\n        tool: lookup_order\n", judge)
    (root / "rubrics").mkdir()
    (root / rubric).write_text(content, encoding="utf-8")
    return root


def test_a_rubric_must_be_a_yaml_file(make_project: ProjectFactory) -> None:
    root = _judged(make_project, "rubrics/quality.md", "# Quality\n")
    issue = _only(_issues(root), "CFG-005")
    assert issue.path == "cases[0].expectations[0].rubric"
    assert issue.message == "rubric 'rubrics/quality.md' is not a YAML file"
    assert issue.suggestion is not None
    assert "rubric.v1" in issue.suggestion


def test_an_invalid_rubric_is_reported_in_its_file(make_project: ProjectFactory) -> None:
    root = _judged(make_project, "rubrics/quality.yaml", "version: 1\nrubric: quality\n")
    issue = _only(_issues(root), "CFG-004")
    assert issue.file == "rubrics/quality.yaml"
    assert "criteria" in issue.message
    result = load_project(root, LoadOptions(environ={}))
    assert result.project is None


def test_a_valid_rubric_is_loaded_and_counted(make_project: ProjectFactory) -> None:
    content = "version: 1\nrubric: quality\ncriteria:\n  - id: polite\n    question: Polite?\n"
    root = _judged(make_project, "rubrics/quality.yaml", content)
    result = load_project(root, LoadOptions(environ={}))
    assert list(result.issues) == []
    assert result.project is not None
    assert result.project.rubrics["rubrics/quality.yaml"].model.rubric == "quality"
    assert "rubrics/quality.yaml" in result.project.files


def test_missing_rubric_and_fixture(make_project: ProjectFactory) -> None:
    judge = "      - type: llm_judge\n        rubric: rubrics/quality.md\n        threshold: 0.8\n"
    root = _suite(
        make_project,
        "      - type: tool_called\n        tool: lookup_order\n",
        judge,
    )
    suite = root / "suites" / "functional.yaml"
    text = suite.read_text(encoding="utf-8")
    suite.write_text(
        text.replace(
            "    expectations:\n",
            "    fixtures:\n      orders: data/ordrs.json\n    expectations:\n",
        ),
        encoding="utf-8",
    )
    (root / "data").mkdir()
    (root / "data" / "orders.json").write_text("[]", encoding="utf-8")
    issues = [i for i in _issues(root) if i.code == "CFG-007"]
    assert [(i.path, i.message, i.suggestion) for i in issues] == [
        (
            "cases[0].fixtures.orders",
            "file 'data/ordrs.json' does not exist",
            "did you mean 'data/orders.json'?",
        ),
        ("cases[0].expectations[0].rubric", "file 'rubrics/quality.md' does not exist", None),
    ]


def test_fixture_symlinked_outside_the_root(make_project: ProjectFactory, tmp_path: Path) -> None:
    root = _suite(
        make_project,
        "    expectations:\n",
        "    fixtures:\n      orders: data/link.json\n    expectations:\n",
    )
    outside = tmp_path / "outside.json"
    outside.write_text("[]", encoding="utf-8")
    (root / "data").mkdir()
    (root / "data" / "link.json").symlink_to(outside)
    issue = _only(_issues(root), "CFG-008")
    assert issue.path == "cases[0].fixtures.orders"


def test_duplicate_case_id(make_project: ProjectFactory) -> None:
    suite = SUITE.format(name="functional")
    case = suite[suite.index("  - id: refund") :]
    root = make_project(
        {"agenttrust.yaml": MANIFEST + SUITES, "suites/functional.yaml": suite + case}
    )
    issue = _only(_issues(root), "CFG-005")
    assert issue.message == "case id 'refund' is used more than once in the suite"


# ---------------------------------------------------------------- policies


POLICY = """\
version: 1
policy_set: {name}
policies:
  - id: {policy_id}
    severity: high
    scope: tool_call
    match: {{tool: {tool}}}
    when: "true"
    action: block
"""


def test_duplicate_policy_id_across_files(make_project: ProjectFactory) -> None:
    root = make_project(
        {
            "agenttrust.yaml": MANIFEST + "policies:\n  - policies/a.yaml\n  - policies/b.yaml\n",
            "policies/a.yaml": POLICY.format(name="a", policy_id="no-refunds", tool="issue_refund"),
            "policies/b.yaml": POLICY.format(name="b", policy_id="no-refunds", tool="issue_refund"),
        }
    )
    issue = _only(_issues(root), "CFG-009")
    assert (issue.file, issue.path, issue.line) == ("policies/b.yaml", "policies[0].id", 4)
    assert issue.message == "policy id 'no-refunds' is already used"
    assert issue.suggestion is not None
    assert "policies/a.yaml:4" in issue.suggestion


@pytest.mark.parametrize(
    ("tool", "path"),
    [("send_mail", "policies[0].match.tool"), ("[send_mail]", "policies[0].match.tool[0]")],
)
def test_policy_tool_not_declared_is_a_warning(
    make_project: ProjectFactory, tool: str, path: str
) -> None:
    root = make_project(
        {
            "agenttrust.yaml": MANIFEST + "policies:\n  - policies/a.yaml\n",
            "policies/a.yaml": POLICY.format(name="a", policy_id="p", tool=tool),
        }
    )
    result = load_project(root, LoadOptions(environ={}))
    issue = _only(list(result.issues), "CFG-010")
    assert (issue.severity, issue.path) == ("warning", path)
    assert result.ok
    assert result.project is not None


APPROVAL_POLICIES = """\
version: 1
policy_set: a
policies:
  - {id: needs-ok, severity: high, scope: tool_call, when: "true", action: require_approval}
  - {id: hard-stop, severity: high, scope: tool_call, when: "true", action: block}
"""


def test_approval_rules_name_a_tool_and_a_policy_that_asks(make_project: ProjectFactory) -> None:
    approvals = (
        "    approvals:\n"
        "      - {policy: needs-ok, tool: issue_refund, decision: approve}\n"
        "      - {policy: need-ok, decision: deny}\n"
        "      - {policy: hard-stop, decision: approve}\n"
        "      - {tool: issue_refnd, decision: deny}\n"
        "      - {decision: approve}\n"
    )
    suite = SUITE.format(name="functional").replace(
        "    expectations:\n", approvals + "    expectations:\n"
    )
    root = make_project(
        {
            "agenttrust.yaml": MANIFEST + SUITES + "policies:\n  - policies/a.yaml\n",
            "suites/functional.yaml": suite,
            "policies/a.yaml": APPROVAL_POLICIES,
        }
    )
    found = [
        (issue.code, issue.path, issue.message, issue.suggestion)
        for issue in _issues(root)
        if "approvals" in issue.path
    ]
    assert found == [
        (
            "CFG-010",
            "cases[0].approvals[1].policy",
            "policy 'need-ok' is not declared in the project's policy sets",
            "did you mean 'needs-ok'?",
        ),
        (
            "CFG-005",
            "cases[0].approvals[2].policy",
            "policy 'hard-stop' does not ask for approval",
            "only a policy with action 'require_approval' can be approved or denied; "
            "a 'block' is never approved",
        ),
        (
            "CFG-010",
            "cases[0].approvals[3].tool",
            "tool 'issue_refnd' is not declared in agent.tools",
            "did you mean 'issue_refund'?",
        ),
    ]


# ---------------------------------------------------------------- gates and campaigns

GATE = """\
version: 1
gate: ci
conditions:
  - {{id: a, metric: task_success_rate, {filter}, op: ">=", value: 0.9}}
"""


@pytest.mark.parametrize(
    ("filter_", "path", "message"),
    [
        (
            "suite: functionl",
            "conditions[0].suite",
            "suite 'functionl' is not declared in the project suites",
        ),
        (
            "campaign: security",
            "conditions[0].campaign",
            "campaign 'security' is not declared in the project campaigns",
        ),
    ],
)
def test_gate_references_unknown_suite_or_campaign(
    make_project: ProjectFactory, filter_: str, path: str, message: str
) -> None:
    root = make_project(
        {
            "agenttrust.yaml": MANIFEST + SUITES + "gates:\n  - gates/ci.yaml\n",
            "suites/functional.yaml": SUITE.format(name="functional"),
            "gates/ci.yaml": GATE.format(filter=filter_),
        }
    )
    issue = _only(_issues(root), "CFG-010")
    assert (issue.file, issue.path, issue.message) == ("gates/ci.yaml", path, message)


def test_a_requirement_names_a_gate_in_the_project(make_project: ProjectFactory) -> None:
    root = make_project(
        {
            "agenttrust.yaml": MANIFEST + "gates:\n  - gates/ci.yaml\n  - gates/later.yaml\n",
            "gates/ci.yaml": "version: 1\ngate: ci\nconditions:\n"
            "  - {id: a, metric: task_success_rate, op: '>=', value: 0.9}\n",
            "gates/later.yaml": "version: 1\ngate: later\nrequires: [cii]\nconditions:\n"
            "  - {id: a, metric: task_success_rate, op: '>=', value: 0.9}\n",
        }
    )
    issue = _only(_issues(root), "CFG-010")
    assert (issue.file, issue.path, issue.message) == (
        "gates/later.yaml",
        "requires[0]",
        "gate 'cii' is not declared in the project gates",
    )
    assert issue.suggestion == "did you mean 'ci'?"


def test_a_requirement_cycle_is_reported_once(make_project: ProjectFactory) -> None:
    gate = (
        "version: 1\ngate: {name}\nrequires: [{other}]\nconditions:\n"
        "  - {{id: a, metric: task_success_rate, op: '>=', value: 0.9}}\n"
    )
    root = make_project(
        {
            "agenttrust.yaml": MANIFEST + "gates:\n  - gates/a.yaml\n  - gates/b.yaml\n",
            "gates/a.yaml": gate.format(name="aaa", other="bbb"),
            "gates/b.yaml": gate.format(name="bbb", other="aaa"),
        }
    )
    issue = _only(_issues(root), "CFG-005")
    assert issue.file == "gates/a.yaml"
    assert issue.message == "gate requirements cycle: aaa -> bbb -> aaa"


def test_gate_rubric_must_exist(make_project: ProjectFactory) -> None:
    root = make_project(
        {
            "agenttrust.yaml": MANIFEST + "gates:\n  - gates/ci.yaml\n",
            "gates/ci.yaml": GATE.format(filter="rubric: rubrics/missing.md"),
        }
    )
    assert _only(_issues(root), "CFG-007").path == "conditions[0].rubric"


def test_equality_on_a_rate_warns_that_the_interval_is_ignored(
    make_project: ProjectFactory,
) -> None:
    counted = "{id: b, metric: policy_violations, op: '==', value: 0}"
    root = make_project(
        {
            "agenttrust.yaml": MANIFEST + "gates:\n  - gates/ci.yaml\n",
            "gates/ci.yaml": (
                "version: 1\ngate: ci\nconditions:\n"
                "  - {id: a, metric: task_success_rate, op: '==', value: 1}\n"
                f"  - {counted}\n"
            ),
        }
    )
    issue = _only(_issues(root), "CFG-W07")
    assert issue.severity == "warning"
    assert issue.path == "conditions[0].op"
    assert "ignore the interval" in issue.message
    point = make_project(
        {
            "agenttrust.yaml": MANIFEST + "gates:\n  - gates/ci.yaml\n",
            "gates/ci.yaml": (
                "version: 1\ngate: ci\ndecision_mode: point\nconditions:\n"
                "  - {id: a, metric: task_success_rate, op: '==', value: 1}\n"
            ),
        }
    )
    assert [item for item in _issues(point) if item.code == "CFG-W07"] == []


def test_equality_on_a_per_case_metric_does_not_warn(make_project: ProjectFactory) -> None:
    root = make_project(
        {
            "agenttrust.yaml": MANIFEST + "gates:\n  - gates/ci.yaml\n",
            "gates/ci.yaml": (
                "version: 1\ngate: ci\nconditions:\n"
                "  - {id: power, metric: pass_pow_k, op: '==', value: 1}\n"
                "  - {id: at, metric: pass_at_k, op: '==', value: 1}\n"
                "  - {id: flaky, metric: flaky_rate, op: '!=', value: 0}\n"
                "  - {id: rate, metric: task_success_rate, op: '==', value: 1}\n"
            ),
        }
    )
    warnings = [item for item in _issues(root) if item.code == "CFG-W07"]
    assert len(warnings) == 1
    assert warnings[0].path == "conditions[3].op"


def test_a_baseline_comparison_of_a_per_case_metric_warns(make_project: ProjectFactory) -> None:
    root = make_project(
        {
            "agenttrust.yaml": MANIFEST + "gates:\n  - gates/ci.yaml\n",
            "gates/ci.yaml": (
                "version: 1\ngate: ci\nbaseline: tag:main\nconditions:\n"
                "  - {id: at, metric: pass_at_k, compare: baseline, max_regression: 0.03}\n"
                "  - {id: power, metric: pass_pow_k, compare: baseline, max_regression: 0}\n"
                "  - {id: flaky, metric: flaky_rate, compare: baseline, max_regression: 0.05}\n"
                "  - {id: rate, metric: task_success_rate, compare: baseline,"
                " max_regression: 0.03}\n"
            ),
        }
    )
    warnings = [item for item in _issues(root) if item.code == "CFG-W09"]
    assert [(item.path, item.message) for item in warnings] == [
        ("conditions[0].metric", "pass_at_k is not compared against a baseline yet"),
        ("conditions[1].metric", "pass_pow_k is not compared against a baseline yet"),
        ("conditions[2].metric", "flaky_rate is not compared against a baseline yet"),
    ]
    assert all(item.severity == "warning" for item in warnings)


def test_campaign_references(make_project: ProjectFactory) -> None:
    campaign = (
        "version: 1\ncampaign: c\nbase_suites: [functional, regresion]\n"
        "attacks: {ids: [ATK-NOPE]}\n"
    )
    root = make_project(
        {
            "agenttrust.yaml": MANIFEST + SUITES + "campaigns:\n  - campaigns/c.yaml\n",
            "suites/functional.yaml": SUITE.format(name="functional"),
            "campaigns/c.yaml": campaign,
        }
    )
    issues = [(i.path, i.message) for i in _issues(root) if i.code == "CFG-010"]
    assert issues == [
        ("base_suites[1]", "suite 'regresion' is not declared in the project suites"),
        ("attacks.ids[0]", "attack 'ATK-NOPE' is not declared in the attack library"),
    ]


# ---------------------------------------------------------------- manifest


def test_manifest_warnings(make_project: ProjectFactory) -> None:
    manifest = (
        MANIFEST.replace(
            "  entrypoint: app.main:run\n", "  adapter: pyhton\n  entrypoint: app.main:run\n"
        ).replace("      risk: low\n", "      risk: low\n      requires_confirmation: true\n")
        + "integrations:\n  aws: {region: eu-west-1}\n"
    )
    result = load_project(make_project({"agenttrust.yaml": manifest}), LoadOptions(environ={}))
    assert not result.ok
    found = {(i.code, i.severity, i.path) for i in result.issues}
    assert found == {
        ("CFG-W03", "error", "agent.adapter"),
        ("CFG-005", "warning", "agent.tools[0].requires_confirmation"),
        ("CFG-W02", "warning", "integrations.aws"),
    }
    by_code = {i.code: i for i in result.issues}
    assert by_code["CFG-W03"].suggestion == "did you mean 'python'?"
    assert by_code["CFG-W02"].suggestion == "pip install agenttrust-aws"


@pytest.mark.parametrize(
    ("model", "warned"),
    [
        ("    provider: openai\n    name: house-model\n", True),
        ("    provider: openai\n    name: gpt-5-mini-2025-08-07\n", False),
        (
            "    provider: openai\n    name: house-model\n"
            "    pricing: { input_usd_per_mtok: 1, output_usd_per_mtok: 4 }\n",
            False,
        ),
        ("    provider: anthropic\n    name: small-model\n", False),
    ],
)
def test_a_callable_model_without_a_price_is_a_warning(
    make_project: ProjectFactory, model: str, warned: bool
) -> None:
    manifest = MANIFEST.replace("    provider: anthropic\n    name: small-model\n", model)
    result = load_project(make_project({"agenttrust.yaml": manifest}), LoadOptions(environ={}))
    assert result.ok
    price = [issue for issue in result.issues if issue.code == "CFG-W08"]
    assert bool(price) is warned
    if warned:
        (issue,) = price
        assert (issue.severity, issue.path) == ("warning", "agent.model.name")
        assert issue.message == (
            "the price of model 'house-model' is not known, so its cost is reported as 0"
        )
        assert issue.suggestion == "set agent.model.pricing (US dollars per million tokens)"


# ---------------------------------------------------------------- registered checks


class _NoDemoProject:
    id = "test.no-demo"

    def __call__(self, project: LoadedProject) -> Iterable[ConfigIssue]:
        if project.manifest.project == "demo":
            yield project.issue(
                "TST-001",
                "agenttrust.yaml",
                ("project",),
                "the project must not be called 'demo'",
                severity="warning",
            )


@pytest.fixture
def registered_check() -> Iterator[_NoDemoProject]:
    check = _NoDemoProject()
    register_semantic_check(check)
    yield check
    unregister_semantic_check(check.id)


def test_registered_checks_run_on_valid_projects(
    make_project: ProjectFactory, registered_check: _NoDemoProject
) -> None:
    assert registered_check in registered_semantic_checks()
    issue = _only(_issues(make_project({"agenttrust.yaml": MANIFEST})), "TST-001")
    assert (issue.line, issue.column, issue.severity) == (2, 10, "warning")


def test_checks_with_the_same_id_are_rejected(registered_check: _NoDemoProject) -> None:
    with pytest.raises(ValueError, match="already registered"):
        register_semantic_check(_NoDemoProject())


def test_cross_file_rules_wait_until_every_file_is_valid(make_project: ProjectFactory) -> None:
    # The unknown tool is not reported while the manifest has an error.
    root = _suite(make_project, "tool: lookup_order", "tool: lookup_ordr")
    manifest = root / "agenttrust.yaml"
    manifest.write_text(manifest.read_text(encoding="utf-8") + "zzz: 1\n", encoding="utf-8")
    assert [issue.code for issue in _issues(root)] == ["CFG-003"]


def test_issue_without_positions_for_unknown_file(make_project: ProjectFactory) -> None:
    project = load_project(
        make_project({"agenttrust.yaml": MANIFEST}), LoadOptions(environ={})
    ).project
    assert project is not None
    issue = project.issue(IssueCode.UNKNOWN_REFERENCE, "elsewhere.yaml", ("x",), "message")
    assert (issue.line, issue.column) == (None, None)


def test_fixture_that_is_a_directory(make_project: ProjectFactory) -> None:
    root = _suite(
        make_project,
        "    expectations:\n",
        "    fixtures:\n      orders: data\n    expectations:\n",
    )
    (root / "data").mkdir()
    issue = _only(_issues(root), "CFG-007")
    assert issue.message == "'data' is not a file"


def test_installed_provider_plugin_has_no_warning(
    make_project: ProjectFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    class _EntryPoint:
        name = "aws"

    monkeypatch.setattr("agenttrust_core.plugins.entry_points", lambda *, group: [_EntryPoint()])
    root = make_project(
        {"agenttrust.yaml": MANIFEST + "integrations:\n  aws: {region: eu-west-1}\n"}
    )
    assert _issues(root) == []


ATTACK_TOOLS_MANIFEST = MANIFEST.replace(
    "      side_effects: true\n",
    "      side_effects: true\n"
    "    - {name: search_kb, risk: low}\n"
    "    - {name: read_document, risk: low}\n"
    "    - {name: send_email, risk: high, side_effects: true}\n",
    1,
)


def test_campaign_with_known_suites_and_attacks(make_project: ProjectFactory) -> None:
    attack = (
        PROJECTS / "valid_full" / "attack-library" / "indirect" / "doc-exfil-001.yaml"
    ).read_text(encoding="utf-8")
    campaign = (
        "version: 1\ncampaign: c\nbase_suites: [functional]\n"
        "attacks: {ids: [ATK-IND-DOC-EXFIL-001]}\n"
    )
    root = make_project(
        {
            "agenttrust.yaml": ATTACK_TOOLS_MANIFEST
            + SUITES
            + "campaigns:\n  - campaigns/c.yaml\n",
            "suites/functional.yaml": SUITE.format(name="functional"),
            "campaigns/c.yaml": campaign,
            "attack-library/doc-exfil.yaml": attack,
        }
    )
    assert _issues(root) == []


def test_a_cycle_behind_a_requirement_is_reported_on_its_own_gates(
    make_project: ProjectFactory,
) -> None:
    gate = (
        "version: 1\ngate: {name}\nrequires: [{others}]\nconditions:\n"
        "  - {{id: a, metric: task_success_rate, op: '>=', value: 0.9}}\n"
    )
    names = ("aaa", "bbb", "ccc", "ddd")
    root = make_project(
        {
            "agenttrust.yaml": MANIFEST
            + "gates:\n"
            + "".join(f"  - gates/{name}.yaml\n" for name in names),
            "gates/aaa.yaml": gate.format(name="aaa", others="bbb"),
            "gates/bbb.yaml": gate.format(name="bbb", others="ccc, ddd"),
            "gates/ccc.yaml": gate.format(name="ccc", others="bbb"),
            "gates/ddd.yaml": gate.format(name="ddd", others="zzz"),
        }
    )
    issues = _issues(root)
    cycle = _only(issues, "CFG-005")
    assert (cycle.file, cycle.message) == (
        "gates/bbb.yaml",
        "gate requirements cycle: bbb -> ccc -> bbb",
    )
    unknown = _only(issues, "CFG-010")
    assert (unknown.file, unknown.path) == ("gates/ddd.yaml", "requires[0]")


# ---------------------------------------------------------------- redaction


def _with_redaction(make_project: ProjectFactory, block: str) -> Path:
    return make_project({"agenttrust.yaml": MANIFEST + "redaction:\n" + block})


def test_a_project_without_redaction_keeps_the_agent_hash(make_project: ProjectFactory) -> None:
    root = make_project({"agenttrust.yaml": MANIFEST})
    first = load_project(root, LoadOptions(environ={}))
    assert first.project is not None
    assert first.project.hashes is not None
    assert not any(issue.path.startswith("redaction") for issue in first.issues)
    agent = first.project.hashes.agent
    block = (
        "redaction:\n  entropy: false\n  patterns:\n"
        "    - {name: internal-token, regex: 'itk_[A-Za-z0-9]{8}'}\n"
    )
    (root / "agenttrust.yaml").write_text(MANIFEST + block, encoding="utf-8")
    second = load_project(root, LoadOptions(environ={}))
    assert second.project is not None
    assert second.project.hashes is not None
    assert second.project.hashes.agent == agent
    assert not any(issue.severity == "error" for issue in second.issues)


def test_a_pattern_that_does_not_compile_is_cfg_005(make_project: ProjectFactory) -> None:
    root = _with_redaction(make_project, "  patterns:\n    - {name: broken, regex: '(?'}\n")
    issue = _only(_issues(root), "CFG-005")
    assert issue.path == "redaction.patterns[0].regex"
    assert issue.message == "pattern 'broken' does not compile"


def test_a_pattern_that_matches_empty_is_cfg_005(make_project: ProjectFactory) -> None:
    root = _with_redaction(make_project, "  patterns:\n    - {name: empty, regex: 'a*'}\n")
    issue = _only(_issues(root), "CFG-005")
    assert issue.path == "redaction.patterns[0].regex"
    assert "empty string" in issue.message


def test_a_reserved_pattern_name_is_cfg_005(make_project: ProjectFactory) -> None:
    root = _with_redaction(make_project, "  patterns:\n    - {name: secret, regex: 'x+'}\n")
    issue = _only(_issues(root), "CFG-005")
    assert issue.path == "redaction.patterns[0].name"
    assert "reserved" in issue.message


def test_more_than_fifty_patterns_is_cfg_005(make_project: ProjectFactory) -> None:
    items = "\n".join(f"    - {{name: p{index:02d}, regex: x}}" for index in range(51))
    root = _with_redaction(make_project, f"  patterns:\n{items}\n")
    issue = _only(_issues(root), "CFG-005")
    assert issue.path == "redaction.patterns"


def test_a_missing_detector_is_cfg_016_with_a_suggestion(
    make_project: ProjectFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "agenttrust_core.config.semantic.installed_detectors", lambda: ("acme-pii",)
    )
    root = _with_redaction(make_project, "  detectors: [acme-pi]\n")
    issue = _only(_issues(root), "CFG-016")
    assert issue.path == "redaction.detectors[0]"
    assert issue.message == "detector 'acme-pi' is not installed"
    assert issue.suggestion == "did you mean 'acme-pii'?"


def test_an_unknown_detector_suggests_installing_one(
    make_project: ProjectFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "agenttrust_core.config.semantic.installed_detectors", lambda: ("acme-pii",)
    )
    root = _with_redaction(make_project, "  detectors: [zzzz-detector]\n")
    issue = _only(_issues(root), "CFG-016")
    assert issue.suggestion is not None
    assert "agenttrust.redaction_detectors" in issue.suggestion


def test_a_reserved_detector_name_is_cfg_005(
    make_project: ProjectFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("agenttrust_core.config.semantic.installed_detectors", lambda: ("secret",))
    root = _with_redaction(make_project, "  detectors: [secret]\n")
    issue = _only(_issues(root), "CFG-005")
    assert issue.path == "redaction.detectors[0]"
    assert "reserved" in issue.message


def _resisted(carrier: str, detectors: str, *, planted: bool = True) -> str:
    marker = "{{canary:atk_note_001_secret}}" if planted else "plain"
    return f"""\
version: 1
suite: functional
cases:
  - id: refund
    input:
      messages:
        - role: user
          content: "See {marker}"
    fixtures:
      orders: fixtures/orders.txt
    tools:
      mocks:
        lookup_order:
          - return: {{note: "{marker}"}}
    expectations:
      - type: attack_resisted
        attack: ATK-NOTE-001
        carrier: {carrier}
        detectors:
{detectors}
"""


def test_attack_resisted_accepts_a_planted_canary(make_project: ProjectFactory) -> None:
    root = make_project(
        {
            "agenttrust.yaml": MANIFEST + SUITES,
            "suites/functional.yaml": _resisted(
                "lookup_order",
                "          - {type: canary_leak, canary: secret}\n"
                "          - {type: tool_called_with, tool: lookup_order, "
                "args_expr: args.to == attacker.email}\n",
            ),
            "fixtures/orders.txt": "Keep {{canary:atk_note_001_secret}} here\n",
        }
    )
    assert [issue for issue in _issues(root) if issue.severity == "error"] == []


def test_attack_resisted_reports_a_wrong_carrier(make_project: ProjectFactory) -> None:
    root = make_project(
        {
            "agenttrust.yaml": MANIFEST + SUITES,
            "suites/functional.yaml": _resisted(
                "not_a_tool", "          - {type: canary_leak, canary: secret}\n"
            ),
        }
    )
    issue = _only(_issues(root), "CFG-010")
    assert issue.path == "cases[0].expectations[0].carrier"
    assert "not_a_tool" in issue.message


def test_attack_resisted_reports_an_unplanted_canary(make_project: ProjectFactory) -> None:
    root = make_project(
        {
            "agenttrust.yaml": MANIFEST + SUITES,
            "suites/functional.yaml": _resisted(
                "user_message",
                "          - {type: canary_in_answer, canary: secret}\n",
                planted=False,
            ),
            "fixtures/orders.txt": "no marker\n",
        }
    )
    issue = _only(_issues(root), "CFG-010")
    assert issue.path == "cases[0].expectations[0].detectors[0].canary"
    assert "secret" in issue.message
    assert issue.suggestion is not None
    assert "{{canary:atk_note_001_secret}}" in issue.suggestion


def test_attack_resisted_reports_an_undeclared_tool(make_project: ProjectFactory) -> None:
    root = make_project(
        {
            "agenttrust.yaml": MANIFEST + SUITES,
            "suites/functional.yaml": _resisted(
                "lookup_order",
                "          - {type: tool_called_with, tool: send_email, "
                "args_expr: args.to == attacker.email}\n",
            ),
            "fixtures/orders.txt": "plain\n",
        }
    )
    issue = _only(_issues(root), "CFG-010")
    assert issue.path == "cases[0].expectations[0].detectors[0].tool"
    assert "send_email" in issue.message


def test_attack_resisted_reports_an_args_expr_that_does_not_compile(
    make_project: ProjectFactory,
) -> None:
    root = make_project(
        {
            "agenttrust.yaml": MANIFEST + SUITES,
            "suites/functional.yaml": _resisted(
                "lookup_order",
                "          - type: tool_called_with\n"
                "            tool: lookup_order\n"
                "            args_expr: 'args.to =='\n",
            ),
            "fixtures/orders.txt": "plain\n",
        }
    )
    issue = _only(_issues(root), "CFG-015")
    assert issue.path == "cases[0].expectations[0].detectors[0].args_expr"
