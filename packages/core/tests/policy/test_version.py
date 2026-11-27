"""A violation records ``policy_id@version``, and the version is the policy set hash."""

from __future__ import annotations

from pathlib import Path

from project_files import ProjectFactory

from agenttrust_core.config import LoadOptions, load_project_or_raise
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.harness.planning import plan_run
from agenttrust_core.harness.ports import EvalContext
from agenttrust_core.models.trajectory import Step, StepKind, Trajectory
from agenttrust_core.policy import create_checker
from agenttrust_core.redaction import Redactor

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

_POLICIES = """\
# note
version: 1
policy_set: default
policies:
  - id: noted
    description: first
    severity: low
    scope: tool_call
    when: "true"
    action: log
  - id: stopped
    severity: high
    scope: tool_call
    when: "1 == 1"
    action: block
"""


def _project(root: Path) -> LoadedProject:
    return load_project_or_raise(root, LoadOptions(environ={}, dotenv=False))


def _identities(project: LoadedProject) -> list[str]:
    trial = plan_run(project, seed=1).trials[0]
    context = EvalContext(
        run_id=trial.run_id,
        trial_id=trial.trial_id,
        seed=trial.seed,
        project=project,
        redactor=Redactor(()),
    )
    call = Step(kind=StepKind.TOOL, name="tool.call", span_id="span", tool="lookup_order", args={})
    violations = create_checker(project).check(Trajectory(steps=(call,)), trial.case, context)
    return [item.identity() for item in violations]


def test_every_violation_records_the_set_hash(make_project: ProjectFactory) -> None:
    project = _project(
        make_project(
            {
                "agenttrust.yaml": _MANIFEST,
                "policies/default.yaml": _POLICIES,
                "suites/smoke.yaml": _SUITE,
            }
        )
    )
    assert project.hashes is not None
    version = project.hashes.policy_sets["default"]
    assert _identities(project) == [f"noted@{version}", f"stopped@{version}"]


def test_the_recorded_version_follows_the_expression_and_not_the_wording(
    make_project: ProjectFactory,
) -> None:
    root = make_project(
        {
            "agenttrust.yaml": _MANIFEST,
            "policies/default.yaml": _POLICIES,
            "suites/smoke.yaml": _SUITE,
        }
    )
    original = _identities(_project(root))
    path = root / "policies" / "default.yaml"
    reworded = _POLICIES.replace("# note", "# reworded")
    path.write_text(reworded.replace("description: first", "description: later"), encoding="utf-8")
    assert _identities(_project(root)) == original

    path.write_text(_POLICIES.replace('when: "1 == 1"', 'when: "false"'), encoding="utf-8")
    changed = _project(root)
    assert changed.hashes is not None
    version = changed.hashes.policy_sets["default"]
    assert _identities(changed) == [f"noted@{version}"]
    assert original[0] != f"noted@{version}"
