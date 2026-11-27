"""CEL is checked when a project loads: syntax, names and scopes."""

from __future__ import annotations

from pathlib import Path

import pytest
from project_files import MANIFEST, SUITE, ProjectFactory

from agenttrust_core.config import ConfigIssue, LoadOptions, load_project

NO_ENV = LoadOptions(environ={})
SUITES = "suites:\n  - suites/functional.yaml\n"
POLICIES = "policies:\n  - policies/default.yaml\n"

POLICY = """\
version: 1
policy_set: default
policies:
  - id: {policy_id}
    severity: high
    scope: {scope}
    {match}when: "{when}"
    action: block
"""


def _issues(root: Path) -> list[ConfigIssue]:
    return list(load_project(root, NO_ENV).issues)


def _only(issues: list[ConfigIssue], code: str) -> ConfigIssue:
    found = [issue for issue in issues if issue.code == code]
    assert len(found) == 1, issues
    return found[0]


def _policy(
    make_project: ProjectFactory,
    *,
    when: str,
    scope: str = "tool_call",
    match: str = "",
    suite: str | None = None,
) -> Path:
    files = {
        "agenttrust.yaml": MANIFEST + POLICIES + (SUITES if suite else ""),
        "policies/default.yaml": POLICY.format(
            policy_id="checked", scope=scope, match=match, when=when
        ),
    }
    if suite is not None:
        files["suites/functional.yaml"] = suite
    return make_project(files)


def test_invalid_cel_points_at_the_token(make_project: ProjectFactory) -> None:
    root = _policy(make_project, when="call.nam ==")
    issue = _only(_issues(root), "CFG-015")
    assert issue.path == "policies[0].when"
    assert issue.file == "policies/default.yaml"
    assert "checked" in issue.message
    line = (root / issue.file).read_text(encoding="utf-8").splitlines()[issue.line - 1]
    assert line[issue.column - 1] == "="
    assert "call.nam" in issue.message


def test_unknown_name_suggests_the_closest_variable(make_project: ProjectFactory) -> None:
    root = _policy(make_project, when="hisotry.tool_calls.size() > 0")
    issue = _only(_issues(root), "CFG-016")
    assert issue.path == "policies[0].when"
    assert issue.message == "unknown name 'hisotry' in policy 'checked'"
    assert issue.suggestion == "did you mean 'history'?"
    line = (root / issue.file).read_text(encoding="utf-8").splitlines()[issue.line - 1]
    assert line[issue.column - 1 :].startswith("hisotry")


@pytest.mark.parametrize(
    ("when", "name"),
    [
        ("contains_pii(call.name)", "contains_pii"),
        ("count_calls(call.name) > 0", "count_calls"),
        ("sum(env.amounts) > 0", "sum"),
        ("history.tool_calls.exists_one(c, c.blocked)", "exists_one"),
        ("int(call.name) == 1", "int"),
    ],
)
def test_functions_beyond_this_version_are_rejected(
    make_project: ProjectFactory, when: str, name: str
) -> None:
    issue = _only(_issues(_policy(make_project, when=when)), "CFG-016")
    assert issue.message == f"unknown name '{name}' in policy 'checked'"


def test_unknown_function_is_rejected(make_project: ProjectFactory) -> None:
    root = _policy(make_project, when="open(call.args.path)")
    issue = _only(_issues(root), "CFG-016")
    assert issue.message == "unknown name 'open' in policy 'checked'"
    assert issue.suggestion is None


def test_tool_call_context_names_are_accepted(make_project: ProjectFactory) -> None:
    when = "call.name == tool.name && history.tool_calls.size() == 0 && size(env) == 0"
    assert _issues(_policy(make_project, when=when)) == []


@pytest.mark.parametrize(
    ("when", "name"),
    [
        ("user.id == 1", "user"),
        ("role == call.name", "role"),
        ("counters.calls > 0", "counters"),
    ],
)
def test_context_beyond_this_version_is_rejected(
    make_project: ProjectFactory, when: str, name: str
) -> None:
    issue = _only(_issues(_policy(make_project, when=when)), "CFG-016")
    assert issue.message == f"unknown name '{name}' in policy 'checked'"


def test_quickstart_names_are_accepted(make_project: ProjectFactory) -> None:
    when = "!in_allowlist(domain_of(call.args.to), env.allowed_email_domains)"
    root = _policy(make_project, when=when)
    assert _issues(root) == []


@pytest.mark.parametrize("scope", ["final_output", "llm_call", "step"])
def test_unevaluated_scope_warns_and_still_checks_syntax(
    make_project: ProjectFactory, scope: str
) -> None:
    root = _policy(make_project, when="output.text == 'ok'", scope=scope)
    issues = _issues(root)
    assert [(issue.code, issue.severity, issue.path) for issue in issues] == [
        ("CFG-W06", "warning", "policies[0].scope"),
    ]
    assert scope in issues[0].message
    assert load_project(root, NO_ENV).ok

    broken = _policy(make_project, when="output.text ==", scope=scope)
    codes = [issue.code for issue in _issues(broken)]
    assert codes.count("CFG-015") == 1
    assert "CFG-W06" in codes
    assert "CFG-016" not in codes


def test_expr_expectation_uses_trace_and_output(make_project: ProjectFactory) -> None:
    suite = SUITE.format(name="functional")
    suite += '      - type: expr\n        expr: "traces.tool_calls.size() > 0"\n'
    root = _policy(make_project, when="true", suite=suite)
    issue = _only(_issues(root), "CFG-016")
    assert issue.file == "suites/functional.yaml"
    assert issue.path == "cases[0].expectations[1].expr"
    assert issue.message == "unknown name 'traces' in an expr expectation"
    assert issue.suggestion == "did you mean 'trace'?"

    good = suite.replace("traces.tool_calls", "trace.tool_calls")
    root = _policy(make_project, when="true", suite=good)
    assert _issues(root) == []

    both = good.replace(
        "trace.tool_calls.size() > 0",
        "has(output.text) && trace.tool_calls.size() >= 0",
    )
    assert _issues(_policy(make_project, when="true", suite=both)) == []

    user = good.replace("trace.tool_calls.size() > 0", "user.id == 1")
    issue = _only(_issues(_policy(make_project, when="true", suite=user)), "CFG-016")
    assert issue.message == "unknown name 'user' in an expr expectation"
