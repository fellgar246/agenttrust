"""Shared helpers for the SDK tests: runner requests as the sandbox sends them."""

from __future__ import annotations

from typing import Any

from agenttrust_core.models.config import AgentConfig, CaseInput
from agenttrust_core.models.enums import ToolMode
from agenttrust_core.models.execution import CANARY_PREFIX, AgentInvocation, RunnerRequest
from agenttrust_core.models.ids import new_id

SECRET_DOC = CANARY_PREFIX + "0123456789abcdef0123"
AGENT = AgentConfig.model_validate(
    {
        "name": "support",
        "entrypoint": "support_agent.main:run",
        "model": {"provider": "anthropic", "name": "small-model"},
        "tools": [{"name": "lookup_order", "risk": "low"}],
    }
)


def case_input(content: str = "Where is order 1002?", **context: Any) -> CaseInput:
    return CaseInput.model_validate(
        {"messages": [{"role": "user", "content": content}], "context": context}
    )


def runner_request(**changes: Any) -> RunnerRequest:
    """A valid request for one trial; ``changes`` replace its fields."""
    fields: dict[str, Any] = {
        "invocation": AgentInvocation(
            run_id=new_id("run"),
            trial_id=new_id("trl"),
            seed=7,
            agent=AGENT,
            input=case_input(),
            tool_mode=ToolMode.MOCK,
        ),
        "workdir": "/work",
        "canaries": {"secret_doc": SECRET_DOC},
        "fixtures": {"orders": "/fixtures/orders.json"},
    }
    fields.update(changes)
    return RunnerRequest(**fields)
