"""From the platform's models to what the agent sees, and back."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

from agenttrust._json_values import NotJsonError, json_value
from agenttrust.context import AgentContext, TrialRun
from agenttrust.contract import AgentInput, AgentOutput, Message
from agenttrust.model import ModelClient, ModelTransport
from agenttrust.tools import ToolRouter
from agenttrust.tracing import Tracer
from agenttrust_core.guards import ToolGuard
from agenttrust_core.models.config import CaseInput
from agenttrust_core.models.domain import TrialOutput
from agenttrust_core.models.execution import Injection, RunnerRequest

__all__ = [
    "InvalidAgentOutputError",
    "agent_input",
    "trial_context",
    "trial_output",
    "trial_run",
]


class InvalidAgentOutputError(Exception):
    """The agent returned something that is not an agent output."""


def agent_input(case: CaseInput) -> AgentInput:
    """The case's input as the agent receives it."""
    return AgentInput(
        messages=tuple(Message(role=item.role, content=item.content) for item in case.messages),
        context=dict(case.context),
    )


def trial_context(
    request: RunnerRequest, tools: ToolRouter, model: ModelClient | None = None
) -> AgentContext:
    """The context of the trial ``request`` asks for; it holds no canary values."""
    invocation = request.invocation
    return AgentContext(
        model=model if model is not None else ModelClient(),
        run_id=invocation.run_id,
        trial_id=invocation.trial_id,
        seed=invocation.seed,
        workdir=Path(request.workdir),
        fixtures={name: Path(path) for name, path in request.fixtures.items()},
        tools=tools,
    )


def trial_run(
    request: RunnerRequest,
    *,
    tracer: Tracer | None = None,
    guards: Sequence[ToolGuard] = (),
    model: ModelTransport | None = None,
    tools: ToolRouter | None = None,
    canaries: Mapping[str, str] | None = None,
    injections: Sequence[Injection] = (),
    trace_model: bool = True,
) -> TrialRun:
    """The trial ``request`` asks for, ready to activate, with its tool router.

    ``model`` carries the agent's model calls to the platform. ``tools`` is the
    router; without one, an in-process broker serves the mocks. ``trace_model`` is
    false when the host records ``llm.call`` itself.

    Raises:
        UnsupportedToolModeError: the trial's tool mode is not available yet.
    """
    router = tools or ToolRouter.for_request(
        request, tracer=tracer, guards=guards, canaries=canaries, injections=injections
    )
    configured = request.invocation.agent.model
    client = ModelClient(
        model,
        provider=configured.provider,
        model=configured.name,
        params=configured.params,
        tracer=tracer if trace_model else None,
    )
    return TrialRun(
        context=trial_context(request, router, client),
        canaries=dict(canaries or {}),
        tracer=tracer,
        tools=router,
        model=client,
    )


def trial_output(value: object) -> TrialOutput | None:
    """What the agent returned as the trial's output.

    Raises:
        InvalidAgentOutputError: ``value`` is not an ``AgentOutput``, a ``str`` or
            ``None``, or its ``data`` is not JSON.
    """
    if value is None:
        return None
    if isinstance(value, str):
        return TrialOutput(text=value)
    if not isinstance(value, AgentOutput):
        raise InvalidAgentOutputError(
            f"the agent returned a {type(value).__name__}; return an AgentOutput, a str "
            "(the final answer) or None"
        )
    try:
        data = json_value(value.data, what="data")
    except NotJsonError as error:
        raise InvalidAgentOutputError(f"the agent output is not valid: {error}") from None
    return TrialOutput(text=value.final_answer, data=data)
