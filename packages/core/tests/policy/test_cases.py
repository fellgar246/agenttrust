"""Declared policy examples: true is a violation, false is a pass, an error is neither."""

from __future__ import annotations

from pathlib import Path

from evaluation_helpers import quickstart
from project_files import ProjectFactory

from agenttrust_core.config import LoadOptions, load_project_or_raise
from agenttrust_core.policy.cases import PolicyTestReport, UntestedPolicy, run_policy_tests

_HIDDEN = "do-not-leak-args-9f3a"

_MANIFEST = """\
version: 1
project: demo
agent:
  name: support
  entrypoint: app.main:run
  model: {provider: anthropic, name: small-model}
  tools:
    - {name: lookup_order, risk: low, side_effects: false}
policies:
  - policies/default.yaml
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


def _report(root: Path) -> PolicyTestReport:
    loaded = load_project_or_raise(root, LoadOptions(environ={}, dotenv=False))
    return run_policy_tests(loaded)


def test_quickstart_examples_pass() -> None:
    report = run_policy_tests(quickstart())
    assert report.ok
    assert [(item.policy_id, item.index, item.expect, item.result) for item in report.results] == [
        ("no-external-email", 0, "violation", "violation"),
        ("no-external-email", 1, "pass", "pass"),
    ]
    assert report.untested == (
        UntestedPolicy(file="policies/default.yaml", policy_id="refund-requires-verification"),
    )


def test_a_missing_env_comes_from_the_policy_set(make_project: ProjectFactory) -> None:
    policies = """\
version: 1
policy_set: default
env:
  limit: 2
policies:
  - id: capped
    severity: low
    scope: tool_call
    when: "env.limit > 1"
    action: log
    tests:
      - input: {}
        expect: violation
      - input: {env: {limit: 0}}
        expect: pass
"""
    report = _report(
        make_project(
            {
                "agenttrust.yaml": _MANIFEST,
                "policies/default.yaml": policies,
                "suites/smoke.yaml": _SUITE,
            }
        )
    )
    assert [(item.result, item.ok) for item in report.results] == [
        ("violation", True),
        ("pass", True),
    ]


def test_an_example_that_disagrees_is_reported(make_project: ProjectFactory) -> None:
    policies = """\
version: 1
policy_set: default
policies:
  - id: always
    severity: low
    scope: tool_call
    when: "false"
    action: log
    tests:
      - input: {}
        expect: violation
"""
    report = _report(
        make_project(
            {
                "agenttrust.yaml": _MANIFEST,
                "policies/default.yaml": policies,
                "suites/smoke.yaml": _SUITE,
            }
        )
    )
    (item,) = report.results
    assert (item.ok, item.expect, item.result, item.reason) == (False, "violation", "pass", None)


def test_an_evaluation_error_fails_the_example_without_the_input(
    make_project: ProjectFactory,
) -> None:
    policies = f"""\
version: 1
policy_set: default
policies:
  - id: typed
    severity: low
    scope: tool_call
    when: "call.args.token > 0"
    action: log
    on_error: allow
    tests:
      - input: {{call: {{args: {{token: "{_HIDDEN}"}}}}}}
        expect: pass
"""
    report = _report(
        make_project(
            {
                "agenttrust.yaml": _MANIFEST,
                "policies/default.yaml": policies,
                "suites/smoke.yaml": _SUITE,
            }
        )
    )
    (item,) = report.results
    assert item.result == "error"
    assert not item.ok
    assert item.reason is not None
    assert _HIDDEN not in item.reason
    assert _HIDDEN not in str(report)


def _scoped(make_project: ProjectFactory, policies: str) -> PolicyTestReport:
    files = {
        "agenttrust.yaml": _MANIFEST,
        "policies/default.yaml": "version: 1\npolicy_set: default\npolicies:\n" + policies,
        "suites/smoke.yaml": _SUITE,
    }
    return _report(make_project(files))


def test_each_scope_takes_its_own_names(make_project: ProjectFactory) -> None:
    report = _scoped(
        make_project,
        """\
  - id: redacts
    severity: high
    scope: tool_result
    when: "contains_pii(result) || error != null || user.role == 'guest'"
    action: redact
    tests:
      - input: {result: {email: ana@example.com}, error: null, user: {role: agent}}
        expect: violation
      - input: {result: {total: 40}, error: null, user: {role: agent}}
        expect: pass
  - id: answer
    severity: high
    scope: final_output
    when: "output.text.contains('secret') && counters.tool_calls > 0"
    action: block
    tests:
      - input: {output: {text: a secret}, counters: {tool_calls: 1}}
        expect: violation
  - id: later
    severity: low
    scope: llm_call
    when: "true"
    action: log
    tests:
      - input: {prompt: anything}
        expect: violation
""",
    )
    assert report.ok, report.results
    assert report.untested == ()


def test_a_name_the_scope_does_not_have_fails_with_a_hint(make_project: ProjectFactory) -> None:
    report = _scoped(
        make_project,
        """\
  - id: typo
    severity: high
    scope: tool_result
    when: "result != null"
    action: block
    tests:
      - input: {reslt: {total: 40}}
        expect: pass
  - id: wrong-scope
    severity: high
    scope: tool_call
    when: "true"
    action: block
    tests:
      - input: {output: {text: hi}}
        expect: violation
  - id: no-examples
    severity: low
    scope: tool_call
    when: "true"
    action: log
""",
    )
    typo, wrong = report.results
    assert (typo.result, typo.ok) == ("error", False)
    assert typo.reason == (
        "input has 'reslt', which a tool_result policy does not see; did you mean 'result'?"
    )
    assert wrong.reason == (
        "input has 'output', which a tool_call policy does not see; "
        "use call, counters, env, history, tool, user"
    )
    assert report.untested == (
        UntestedPolicy(file="policies/default.yaml", policy_id="no-examples"),
    )
