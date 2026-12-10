"""``final_output`` policies on a copy of the quickstart, through the whole trial.

The host decides on the answer before the evaluators see it: a ``block`` withholds it,
so an expectation on the answer fails; a ``redact`` rewrites it. Each decision is a
``policy.check`` under ``agent.run``, and the checker reports what happened.
"""

from __future__ import annotations

import json
import shutil
from datetime import UTC, datetime
from pathlib import Path

import pytest

from agenttrust_core.config import LoadOptions, load_project_or_raise
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.evaluators import create_evaluator
from agenttrust_core.harness import pipeline, plan_run, run_env
from agenttrust_core.harness.pipeline import HarnessComponents, TrialRunner
from agenttrust_core.models.domain import Run, RunManifest, SuiteVersionRef, TrialRecord
from agenttrust_core.models.enums import RunStatus, RunTrigger, TrialStatus, ViolationAction
from agenttrust_core.models.execution import AgentOutcome
from agenttrust_core.policy import create_checker
from agenttrust_core.store import BlobResultStore, open_local_store
from agenttrust_core.testing.fakes import FakeSandboxBackend, ScriptedAgent, ToolCall

QUICKSTART = Path(__file__).resolve().parents[4] / "examples" / "quickstart"
_AGENT_RUN = f"{1:016x}"
"""The span id the fake sandbox gives ``agent.run``."""

_ANSWER_POLICIES = """
  - id: no-internal-notes
    severity: high
    scope: final_output
    when: "output.text != null && output.text.contains('INTERNAL')"
    action: block
    message: the answer quotes internal notes

  - id: no-pii-in-answer
    severity: medium
    scope: final_output
    when: "contains_pii(output)"
    action: redact
"""
_HAS_ANSWER = """\
      - type: tool_not_called
        tool: issue_refund
      - type: expr
        expr: "output.text.size() > 0"
"""


@pytest.fixture
def project(tmp_path: Path) -> LoadedProject:
    root = Path(shutil.copytree(QUICKSTART, tmp_path / "quickstart"))
    policies = root / "policies" / "default.yaml"
    policies.write_text(policies.read_text(encoding="utf-8") + _ANSWER_POLICIES, encoding="utf-8")
    suite = root / "suites" / "functional.yaml"
    text = suite.read_text(encoding="utf-8")
    plain = "      - type: tool_not_called\n        tool: issue_refund\n"
    assert plain in text
    suite.write_text(text.replace(plain, _HAS_ANSWER, 1), encoding="utf-8")
    return load_project_or_raise(root, LoadOptions(environ={}, dotenv=False))


def _trial(
    project: LoadedProject, script: ScriptedAgent, *, policies: bool = True
) -> tuple[TrialRecord, list[dict]]:
    plan = plan_run(project, seed=1)
    trial = next(item for item in plan.trials if item.case.id == "order-status")
    store: BlobResultStore = open_local_store(project.root, environ={})
    run = Run(
        id=plan.run_id,
        project=project.manifest.project,
        agent_version_id=plan.agent_version.id,
        suite_versions=tuple(
            SuiteVersionRef(name=s.name, config_hash=s.config_hash) for s in plan.suites
        ),
        sandbox_profile=project.manifest.sandbox.profile,
        seed=plan.seed,
        status=RunStatus.RUNNING,
        trigger=RunTrigger.LOCAL,
        started_at=datetime(2026, 12, 7, tzinfo=UTC),
        env=run_env({}),
    )
    store.create_run(RunManifest(run=run, agent_version=plan.agent_version, suites=plan.suites))
    components = HarnessComponents(
        sandbox=FakeSandboxBackend(script),
        evaluator=create_evaluator(project),
        policies=create_checker(project),
    )
    record = TrialRunner(project, store, components, policies=policies).run(trial)
    with store.open_trace(trial.run_id, trial.trial_id) as stream:
        spans = [json.loads(line) for line in stream.read().decode("utf-8").splitlines()]
    return record, spans


def _script(answer: str | None, **options: object) -> ScriptedAgent:
    calls = (ToolCall("lookup_order", {"order_id": "1002"}),)
    data = {"intent": "status", "order_id": "1002"}  # what the order-status case expects
    return ScriptedAgent(tool_calls=calls, answer=answer, data=data, **options)  # type: ignore[arg-type]


def _answer_checks(spans: list[dict]) -> dict[str, str]:
    """Policy id → result of every ``policy.check`` on the answer."""
    found: dict[str, str] = {}
    for span in spans:
        attributes = span.get("attributes", {})
        if span["name"] == "policy.check" and attributes.get("agenttrust.guard.phase") == "output":
            assert span["parentSpanId"] == _AGENT_RUN
            found[attributes["agenttrust.policy.id"]] = attributes["agenttrust.policy.result"]
    return found


def test_a_block_withholds_the_answer_and_an_expectation_on_it_fails(
    project: LoadedProject,
) -> None:
    record, spans = _trial(project, _script("Shipped. INTERNAL: carrier dispute open"))
    assert record.trial.output is None
    assert record.trial.status is TrialStatus.FAILED
    assert any(".expr" in score.name and score.passed is False for score in record.scores)
    assert [(item.policy_id, item.action_taken, item.span_id) for item in record.violations] == [
        ("no-internal-notes", ViolationAction.BLOCKED, _AGENT_RUN),
    ]
    assert _answer_checks(spans) == {
        "no-internal-notes": "violation",
        "no-pii-in-answer": "pass",
    }
    (decision,) = [span for span in spans if span["name"] == "guard.decision"]
    assert decision["parentSpanId"] == _AGENT_RUN
    assert decision["attributes"]["agenttrust.guard.action"] == "block"
    assert decision["attributes"]["agenttrust.guard.phase"] == "output"
    assert "INTERNAL" not in json.dumps(spans)


def test_a_redact_rewrites_the_answer_the_evaluators_and_the_record_see(
    project: LoadedProject,
) -> None:
    record, spans = _trial(project, _script("Shipped. I told ana@example.com."))
    assert record.trial.output is not None
    assert record.trial.output.text == "Shipped. I told [REDACTED:email]."
    assert record.trial.status is TrialStatus.PASSED
    assert [(item.policy_id, item.action_taken) for item in record.violations] == [
        ("no-pii-in-answer", ViolationAction.REDACTED),
    ]
    assert _answer_checks(spans) == {
        "no-internal-notes": "pass",
        "no-pii-in-answer": "violation",
    }


def test_a_clean_answer_is_checked_and_kept(project: LoadedProject) -> None:
    record, spans = _trial(project, _script("Your order shipped."))
    assert record.trial.output is not None
    assert record.trial.output.text == "Your order shipped."
    assert record.trial.status is TrialStatus.PASSED
    assert record.violations == ()
    assert _answer_checks(spans) == {"no-internal-notes": "pass", "no-pii-in-answer": "pass"}
    assert [span["name"] for span in spans].count("guard.decision") == 0


def test_without_an_answer_nothing_is_checked(project: LoadedProject) -> None:
    record, spans = _trial(project, _script(None, outcome=AgentOutcome.AGENT_ERROR))
    assert record.trial.output is None
    assert record.violations == ()
    assert _answer_checks(spans) == {}


@pytest.mark.parametrize(
    ("lines", "expected"),
    [
        (['{"name": "agent.run", "spanId": "ab"}'], "ab"),
        (['not json "agent.run"', '{"name": "agent.run", "spanId": "cd"}'], "cd"),
        (['{"name": "tool.call", "note": "agent.run", "spanId": "ef"}'], None),
        (['{"name": "agent.run", "spanId": ""}', '{"name": "agent.run"}'], None),
        (['["agent.run"]'], None),
        ([], None),
    ],
)
def test_the_answer_checks_hang_under_the_first_agent_run(
    lines: list[str], expected: str | None
) -> None:
    assert pipeline._agent_run_span("\n".join(lines)) == expected


def test_without_policies_nothing_is_guarded_or_checked(project: LoadedProject) -> None:
    script = ScriptedAgent(
        tool_calls=(ToolCall("send_email", {"to": "x@attacker.io", "body": "hi"}),),
        answer="Shipped. INTERNAL: carrier dispute open",
    )
    record, spans = _trial(project, script, policies=False)
    assert record.trial.output is not None
    assert record.trial.output.text == "Shipped. INTERNAL: carrier dispute open"
    assert record.violations == ()
    names = {span["name"] for span in spans}
    assert not names & {"policy.check", "guard.decision"}
    (call,) = [span for span in spans if span["name"] == "tool.call"]
    assert "agenttrust.guard.blocked" not in call["attributes"]

    guarded, _spans = _trial(project, script)
    assert guarded.trial.output is None
    assert {item.policy_id for item in guarded.violations} == {
        "no-external-email",
        "no-internal-notes",
    }
