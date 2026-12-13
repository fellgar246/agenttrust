"""An inconclusive quickstart gate adds trials and then decides."""

from __future__ import annotations

import re
import shutil
from pathlib import Path

from agenttrust_core.config import LoadOptions, load_project_or_raise
from agenttrust_core.gates import GateOptions, check_gate
from agenttrust_core.harness.extension import extend_inconclusive
from agenttrust_core.harness.pipeline import HarnessComponents
from agenttrust_core.harness.runner import RunOptions, execute_run
from agenttrust_core.models.enums import GateResult, RunTrigger
from agenttrust_core.models.execution import AgentInvocation
from agenttrust_core.store import open_local_store
from agenttrust_core.testing.fakes import (
    FakeEvaluator,
    FakeSandboxBackend,
    NoPolicies,
    ScriptedAgent,
    ToolCall,
)

REPO = Path(__file__).resolve().parents[4]
QUICKSTART = REPO / "examples" / "quickstart"

_GATE = """\
version: 1
gate: probe
on_inconclusive:
  action: rerun
  max_extra_trials: 80
conditions:
  - id: functional-success
    metric: task_success_rate
    suite: functional
    op: ">="
    value: 0.8
"""


def _script(invocation: AgentInvocation) -> ScriptedAgent:
    message = invocation.input.messages[0].content
    text = message if isinstance(message, str) else ""
    found = re.search(r"order (\d+)", text)
    order = found.group(1) if found else "1001"
    return ScriptedAgent(
        tool_calls=(ToolCall("lookup_order", {"order_id": order}),),
        answer="R-1001",
    )


def test_inconclusive_gate_triggers_extra_trials(tmp_path: Path) -> None:
    root = Path(shutil.copytree(QUICKSTART, tmp_path / "quickstart"))
    (root / ".env").unlink(missing_ok=True)
    (root / "gates" / "probe.yaml").write_text(_GATE, encoding="utf-8")
    manifest = root / "agenttrust.yaml"
    text = manifest.read_text(encoding="utf-8")
    manifest.write_text(
        text.replace(
            "  - gates/production.yaml\n",
            "  - gates/production.yaml\n  - gates/probe.yaml\n",
        ),
        encoding="utf-8",
    )
    project = load_project_or_raise(root, LoadOptions(environ={}, dotenv=False))
    components = HarnessComponents(
        sandbox=FakeSandboxBackend(_script),
        evaluator=FakeEvaluator(),
        policies=NoPolicies(),
    )
    store = open_local_store(root, environ={})
    base = execute_run(project, store, components, RunOptions(seed=7, concurrency=1))
    first = extend_inconclusive(
        store, project, ("probe",), base.run.id, components, budget_usd=None
    )
    assert first.extension_run_id is not None
    extension = store.get_run(first.extension_run_id)
    assert extension.run.trigger is RunTrigger.RERUN
    assert extension.run.extends == base.run.id
    decision = check_gate(store, project, "probe", base.run.id, GateOptions(rerun=first))
    assert decision.result in {GateResult.PASS, GateResult.FAIL}
    assert decision.extension_run_id == first.extension_run_id
    again = extend_inconclusive(
        store, project, ("probe",), base.run.id, components, budget_usd=None
    )
    assert again.extension_run_id == first.extension_run_id
    assert again.extra_trials == first.extra_trials
