"""Declared policy examples: true is a violation, false is a pass, an error is neither."""

from __future__ import annotations

from pathlib import Path

from evaluation_helpers import quickstart
from project_files import ProjectFactory

from agenttrust_core.config import LoadOptions, load_project_or_raise
from agenttrust_core.policy.cases import PolicyTestReport, run_policy_tests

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
