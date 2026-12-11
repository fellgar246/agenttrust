"""A run distinguishes objective checks from a judge, and reports an untrusted calibration."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import pytest
from cli_runs import clean_environment, invoke, run_dirs

from agenttrust_core.config import LoadOptions, load_project_or_raise
from agenttrust_core.config.hashing import HashKind, config_hash
from agenttrust_core.evaluators import create_evaluator
from agenttrust_core.harness import HarnessComponents
from agenttrust_core.judges import SYSTEM_PROMPT
from agenttrust_core.models.domain import JudgeCalibrationRecord
from agenttrust_core.models.execution import AgentInvocation
from agenttrust_core.models.ids import new_id
from agenttrust_core.models.llm import ModelRequest
from agenttrust_core.store import open_local_store
from agenttrust_core.testing.fakes import (
    FakeModelProvider,
    FakeSandboxBackend,
    NoPolicies,
    ScriptedAgent,
    ToolCall,
)

RUBRIC = "rubrics/refund_quality.yaml"
WARNING = f"judge calibration for {RUBRIC} is uncalibrated (low_agreement)"
STALE = f"judge calibration for {RUBRIC} is stale: the rubric changed"

_MANIFEST = """\
version: 1
project: evidence
agent:
  name: support
  entrypoint: app.main:run
  model:
    provider: anthropic
    name: fake-agent
  tools:
    - name: lookup_order
      risk: low
defaults:
  repeat: 1
  tool_mode: mock
  budget_usd: 2
suites:
  - suites/functional.yaml
gates:
  - gates/staging.yaml
judges:
  default:
    provider: anthropic
    name: fake-judge
"""

_SUITE = """\
version: 1
suite: functional
cases:
  - id: checked
    input:
      messages:
        - role: user
          content: refund
    tools:
      mocks:
        lookup_order:
          - return: {ok: true}
    expectations:
      - type: output_contains
        value: R-1001
      - type: tool_called
        tool: lookup_order
      - type: llm_judge
        rubric: rubrics/refund_quality.yaml
        threshold: 0.8
  - id: judged
    input:
      messages:
        - role: user
          content: refund
    expectations:
      - type: llm_judge
        rubric: rubrics/refund_quality.yaml
        threshold: 0.8
"""

_RUBRIC = """\
version: 1
rubric: refund-quality
sees: [output]
criteria:
  - id: confirms-refund
    question: Does the reply confirm that the refund was issued?
"""

_GATE = """\
version: 1
gate: staging
on_fail: block
conditions:
  - id: refund-quality
    metric: judge_score
    rubric: rubrics/refund_quality.yaml
    op: ">="
    value: 0.8
"""


def _answer(request: ModelRequest) -> str:
    if request.messages[0].content == SYSTEM_PROMPT:
        return json.dumps(
            {"criteria": [{"id": "confirms-refund", "met": True, "rationale": "shown"}]}
        )
    return "Refunded. Reference R-1001."


def _agent(invocation: AgentInvocation) -> ScriptedAgent:
    return ScriptedAgent(
        tool_calls=(ToolCall("lookup_order", {"order_id": "1001"}),),
        answer="Refunded. Reference R-1001.",
    )


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    clean_environment(monkeypatch)
    root = tmp_path / "project"
    files = {
        "agenttrust.yaml": _MANIFEST,
        "suites/functional.yaml": _SUITE,
        RUBRIC: _RUBRIC,
        "gates/staging.yaml": _GATE,
    }
    for relative, content in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    fake = FakeModelProvider(_answer)
    monkeypatch.setattr(
        "agenttrust_cli.commands.run.default_providers", lambda secret: {"anthropic": fake}
    )

    def components(loaded: Any) -> HarnessComponents:
        return HarnessComponents(
            sandbox=FakeSandboxBackend(_agent),
            evaluator=create_evaluator(loaded),
            policies=NoPolicies(),
        )

    monkeypatch.setattr("agenttrust_cli.commands.run.load_components", components)
    return root


def _store_calibration(
    root: Path,
    *,
    state: Literal["calibrated", "uncalibrated"],
    reason: Literal["low_agreement"] | None,
    kappa: float,
) -> None:
    loaded = load_project_or_raise(root, LoadOptions(environ={}, dotenv=False))
    rubric_hash = config_hash(HashKind.RUBRIC, loaded.rubrics[RUBRIC].model)
    low = 0.2 if state == "uncalibrated" else 0.8
    high = 0.5 if state == "uncalibrated" else 0.95
    open_local_store(root).write_judge_calibration(
        JudgeCalibrationRecord(
            id=new_id("cal"),
            rubric=RUBRIC,
            judge="default",
            state=state,
            reason=reason,
            kappa=kappa,
            ci_low=low,
            ci_high=high,
            examples=100,
            created_at=datetime(2026, 11, 1, tzinfo=UTC),
            rubric_hash=rubric_hash,
            judge_model=loaded.manifest.judges["default"].name,
        )
    )


def _run(root: Path) -> Any:
    return invoke("run", "--project", str(root), "--no-color")


def _latest(root: Path) -> Path:
    return run_dirs(root)[-1]


def test_an_uncalibrated_judge_is_named_in_every_report_and_the_gate(project: Path) -> None:
    _store_calibration(project, state="uncalibrated", reason="low_agreement", kappa=0.4)
    ran = _run(project)
    assert ran.exit_code == 0, ran.output
    assert WARNING in ran.stdout
    assert "checked:" in ran.stdout
    assert "rests on objective checks and an LLM judge" in ran.stdout
    assert "judged:" in ran.stdout
    assert "rests only on an LLM judge" in ran.stdout
    run = _latest(project)
    html = (run / "reports" / "report.html").read_text(encoding="utf-8")
    report = json.loads((run / "reports" / "report.json").read_text(encoding="utf-8"))
    junit = (run / "reports" / "junit.xml").read_text(encoding="utf-8")
    for kind in ("objective check", "trajectory", "LLM judge"):
        assert kind in html
    assert "This trial rests only on an LLM judge." in html
    assert "This trial rests on objective checks and an LLM judge." in html
    assert WARNING in html
    assert WARNING in report["warnings"]
    by_case = {case["case_id"]: case for suite in report["suites"] for case in suite["cases"]}
    assert by_case["checked"]["evidence"] == "mixed"
    assert by_case["judged"]["evidence"] == "judge"
    kinds = {
        verdict["kind"]
        for case in by_case.values()
        for trial in case["trials"]
        for verdict in trial["verdicts"]
    }
    assert kinds == {"deterministic", "trajectory", "judge"}
    assert 'name="evidence" value="judge"' in junit
    assert 'name="evidence" value="mixed"' in junit
    assert 'name="expectation.0.evidence" value="deterministic"' in junit
    assert 'name="expectation.1.evidence" value="trajectory"' in junit
    assert 'name="expectation.2.evidence" value="judge"' in junit
    assert WARNING in junit
    stored_kinds = {
        score["kind"]
        for path in (run / "trials").glob("*.json")
        for score in json.loads(path.read_text(encoding="utf-8"))["scores"]
        if score["name"].startswith("expectation.") and score.get("kind")
    }
    assert stored_kinds >= {"deterministic", "trajectory", "judge"}
    summary = project / "gate.md"
    checked = invoke(
        "gate",
        "check",
        "staging",
        "--project",
        str(project),
        "--no-color",
        "--summary",
        str(summary),
    )
    assert checked.exit_code == 0, checked.output
    assert WARNING in checked.stdout
    assert "refund-quality rests on an LLM judge" in checked.stdout
    text = summary.read_text(encoding="utf-8")
    assert WARNING in text or "low_agreement" in text
    assert "rests on an LLM judge" in text


def test_editing_the_rubric_makes_the_report_and_the_gate_say_stale(project: Path) -> None:
    _store_calibration(project, state="calibrated", reason=None, kappa=0.9)
    first = _run(project)
    assert first.exit_code == 0, first.output
    assert "is stale" not in first.stdout
    html = (_latest(project) / "reports" / "report.html").read_text(encoding="utf-8")
    assert f"{RUBRIC} is calibrated" in html
    rubric = project / RUBRIC
    rubric.write_text(
        rubric.read_text(encoding="utf-8").replace(
            "Does the reply confirm that the refund was issued?",
            "Does the reply name the amount?",
        ),
        encoding="utf-8",
    )
    second = _run(project)
    assert second.exit_code == 0, second.output
    assert STALE in second.stdout
    page = (_latest(project) / "reports" / "report.html").read_text(encoding="utf-8")
    data = json.loads((_latest(project) / "reports" / "report.json").read_text(encoding="utf-8"))
    xml = (_latest(project) / "reports" / "junit.xml").read_text(encoding="utf-8")
    assert STALE in page
    assert STALE in data["warnings"]
    assert STALE in xml
    assert data["calibrations"][0]["state"] == "stale"
    assert data["calibrations"][0]["changed"] == ["rubric"]
    summary = project / "gate.md"
    checked = invoke(
        "gate",
        "check",
        "staging",
        "--project",
        str(project),
        "--no-color",
        "--summary",
        str(summary),
    )
    assert checked.exit_code == 0, checked.output
    assert STALE in checked.stdout
    written = summary.read_text(encoding="utf-8")
    assert "the rubric changed" in written
    assert "rests on an LLM judge" in written
