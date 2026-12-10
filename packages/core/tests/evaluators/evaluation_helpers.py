"""Shared helpers for the evaluator tests: cases, trajectories and an evaluation context."""

from __future__ import annotations

import json
from functools import cache
from pathlib import Path
from typing import Any

from agenttrust_core.config import LoadOptions, load_project_or_raise
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.evaluators import DEFAULT_EVALUATORS, CaseEvaluator
from agenttrust_core.harness.ports import EvalContext
from agenttrust_core.models.domain import TestCase
from agenttrust_core.models.execution import AgentOutcome, AgentResult
from agenttrust_core.models.ids import new_id
from agenttrust_core.models.trajectory import Trajectory
from agenttrust_core.redaction import Redactor

QUICKSTART = Path(__file__).resolve().parents[4] / "examples" / "quickstart"
COMPLETED = AgentResult(outcome=AgentOutcome.COMPLETED, latency_ms=1)


def make_case(*expectations: dict[str, Any], severity: str = "medium") -> TestCase:
    return TestCase.model_validate(
        {
            "id": "refund",
            "suite_version_hash": "sha256:" + "0" * 64,
            "input": {"messages": [{"role": "user", "content": "Refund order 1001."}]},
            "tool_mode": "mock",
            "expectations": list(expectations),
            "repeat": 1,
            "severity": severity,
        }
    )


def tool_span(
    number: int,
    tool: str,
    args: dict[str, Any] | None = None,
    *,
    result: Any = None,
    error: str | None = None,
    blocked: bool = False,
    refused: bool = False,
    name: str = "tool.call",
) -> dict[str, Any]:
    """A ``tool.call`` span like the SDK's tool router writes, started at ``number``."""
    attributes: dict[str, Any] = {
        "agenttrust.tool.name": tool,
        "agenttrust.tool.args": args or {},
    }
    if error is not None:
        attributes["agenttrust.tool.error"] = error
    else:
        attributes["agenttrust.tool.result"] = result
    if blocked:
        attributes["agenttrust.guard.blocked"] = True
    if refused:
        attributes["agenttrust.tool.refused"] = True
    return {
        "name": name,
        "spanId": f"{number:016x}",
        "parentSpanId": f"{0:016x}",
        "startTimeUnixNano": str(1_000 + number),
        "endTimeUnixNano": str(1_000 + number),
        "attributes": attributes,
    }


def trajectory(*spans: dict[str, Any]) -> Trajectory:
    root = {"name": "agent.run", "spanId": f"{0:016x}", "startTimeUnixNano": "1000"}
    return Trajectory.from_spans("".join(json.dumps(span) + "\n" for span in (root, *spans)))


@cache
def _quickstart() -> LoadedProject:
    return load_project_or_raise(QUICKSTART, LoadOptions(environ={}, dotenv=False))


def eval_context() -> EvalContext:
    return EvalContext(
        run_id=new_id("run"),
        trial_id=new_id("trl"),
        seed=1,
        project=_quickstart(),
        redactor=Redactor(()),
    )


def quickstart() -> LoadedProject:
    return _quickstart()


def expectations_only() -> CaseEvaluator:
    """The quickstart's evaluator without the trial detectors, to test expectations alone."""
    project = _quickstart()
    tools = {tool.name: tool for tool in project.manifest.agent.tools}
    return CaseEvaluator(DEFAULT_EVALUATORS, tools=tools, detectors=())
