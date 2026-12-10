"""In-memory stand-ins for the harness ports, for tests and demos without a sandbox.

``FakeSandboxBackend`` runs a scripted agent instead of real code: it makes the tool
calls of its script, answers them from the case's mocks, and reports spans in the same
OpenTelemetry JSON form a real agent runtime writes. It also counts sessions, so tests
can check concurrency and teardown.
"""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Final

from pydantic import JsonValue

from agenttrust_core.errors import (
    ModelBudgetExceededError,
    ModelUnavailableError,
    SandboxUnavailableError,
    UnsafeProfileError,
)
from agenttrust_core.harness.planning import PlannedTrial
from agenttrust_core.harness.ports import (
    BaseTrialHook,
    EvalContext,
    EvalOutcome,
    FailedExpectation,
    HookOutcome,
    ModelHandler,
    ToolHandler,
)
from agenttrust_core.llm.gateway import model_error
from agenttrust_core.models.config import (
    MaxToolCallsExpectation,
    ModelConfig,
    ToolCalledExpectation,
    ToolDeclaration,
)
from agenttrust_core.models.domain import (
    ErrorInfo,
    TestCase,
    TokenUsage,
    TrialOutput,
    Violation,
)
from agenttrust_core.models.enums import SandboxProfile, ToolMode
from agenttrust_core.models.execution import (
    AgentInvocation,
    AgentOutcome,
    AgentResult,
    ToolRequestMessage,
    TrialSetup,
)
from agenttrust_core.models.llm import ChatMessage, ModelRequest, ModelResponse
from agenttrust_core.models.trajectory import Trajectory
from agenttrust_core.toolbroker import ToolBroker
from agenttrust_core.toolsim import fill_canaries
from agenttrust_core.tracing.spans import HostSpans

__all__ = [
    "FakeEvaluator",
    "FakeModelProvider",
    "FakeSandboxBackend",
    "FakeSandboxSession",
    "NoPolicies",
    "RecordingHook",
    "ScriptedAgent",
    "ToolCall",
]

_BASE_NS: Final = 1_767_225_600 * 10**9  # 2026-01-01T00:00:00Z
_STEP_NS: Final = 1_000_000


@dataclass(frozen=True, slots=True)
class ToolCall:
    tool: str
    args: Mapping[str, JsonValue] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ScriptedAgent:
    """What the fake agent does in one trial."""

    tool_calls: tuple[ToolCall, ...] = ()
    answer: str | None = "Done."
    data: JsonValue = None
    """Structured output returned with the answer."""
    outcome: AgentOutcome = AgentOutcome.COMPLETED
    error_type: str = "RuntimeError"
    """Exception type reported for ``agent_error`` and ``infra_error``."""
    error_message: str = "scripted failure"
    delay_s: float = 0.0
    """Real time the run takes, to exercise concurrency."""
    latency_ms: int = 25
    tokens: TokenUsage = field(
        default_factory=lambda: TokenUsage(input_tokens=120, output_tokens=30)
    )
    cost_usd: Decimal = Decimal("0.0002")
    extra_span_lines: tuple[str, ...] = ()
    """Raw lines appended to the spans, for example invalid JSON."""
    model_prompts: tuple[str, ...] = ()
    """User messages sent to the model, one call each. When set, the answer is the
    model's replies joined with `` | ``, and tokens and cost are the model's."""
    catch_model_error: bool = False
    """When a model call exceeds the trial's budget, keep going and finish with the
    answer so far. A later refusal does not repeat the event. The runner delivers
    that error as ``ModelError``, which the agent can catch."""
    model_resolved_name: str | None = None
    """Exact model version this trial reports. A model reply replaces it."""


class FakeModelProvider:
    """A model provider that answers ``answer(request)`` and records each request."""

    def __init__(
        self,
        answer: Callable[[ModelRequest], str] | None = None,
        *,
        usage: TokenUsage | None = None,
        resolved: str | None = "fake-model-0001",
    ) -> None:
        self._answer = answer if answer is not None else _echo
        self._usage = usage if usage is not None else TokenUsage(input_tokens=10, output_tokens=5)
        self._resolved = resolved
        self._lock = threading.Lock()
        self.requests: list[ModelRequest] = []

    def complete(self, model: ModelConfig, request: ModelRequest) -> ModelResponse:
        with self._lock:
            self.requests.append(request)
        return ModelResponse(
            message=ChatMessage(role="assistant", content=self._answer(request)),
            finish_reason="stop",
            usage=self._usage,
            model_resolved=self._resolved,
            source="live",
        )


def _echo(request: ModelRequest) -> str:
    return f"echo: {request.messages[-1].content}"


Script = ScriptedAgent | Callable[[AgentInvocation], ScriptedAgent]


def _live_body(
    bodies: Mapping[str, Callable[..., JsonValue]], name: str, args: Mapping[str, JsonValue]
) -> tuple[JsonValue, str | None]:
    """Run a scripted live tool. A missing body or a non-JSON result is an error result."""
    body = bodies.get(name)
    if body is None:
        return None, f"tool '{name}' has no body in the sandbox"
    try:
        result = body(**dict(args))
    except Exception as error:
        text = str(error).strip() or type(error).__name__
        return None, text
    try:
        json.dumps(result)
    except (TypeError, ValueError):
        return None, f"the result of tool '{name}' is not JSON"
    return result, None


def _scripted_broker(invocation: AgentInvocation, setup: TrialSetup) -> ToolBroker:
    """The broker a scripted trial uses when the caller did not pass one.

    A mock whose tool is not in ``agent.tools`` is still served: the script names the
    tool, and the declaration check is what the pipeline's broker does.
    """
    declared = {tool.name: tool for tool in invocation.agent.tools}
    for name in invocation.mocks:
        declared.setdefault(name, ToolDeclaration.model_validate({"name": name, "risk": "low"}))
    return ToolBroker(
        mode=ToolMode.MOCK,
        declarations=tuple(declared.values()),
        mocks=invocation.mocks,
        canaries={canary.name: canary.value for canary in setup.canaries},
        injections=setup.injections,
    )


def _trace(records: list[dict[str, JsonValue]], extra: tuple[str, ...]) -> str:
    lines = [json.dumps(item, sort_keys=True) for item in records]
    return "\n".join([*lines, *extra]) + "\n"


def _answer_text(
    script: ScriptedAgent, replies: list[str], canaries: Mapping[str, str]
) -> str | None:
    if replies:
        return " | ".join(replies)
    return fill_canaries(script.answer, canaries) if script.answer else None


class FakeSandboxSession:
    def __init__(self, backend: FakeSandboxBackend, setup: TrialSetup) -> None:
        self._backend = backend
        self.setup = setup
        self._closed = False

    def run(
        self,
        invocation: AgentInvocation,
        models: ModelHandler | None = None,
        tools: ToolHandler | None = None,
    ) -> AgentResult:
        script = self._backend.script_for(invocation)
        if script.delay_s:
            time.sleep(script.delay_s)
        clock = iter(range(1, 10_000))

        def clock_ns() -> int:
            return _BASE_NS + next(clock) * _STEP_NS

        records: list[dict[str, JsonValue]] = []
        host = HostSpans(invocation.trial_id, clock_ns=clock_ns, sink=records.append)
        records.append(
            {
                "traceId": host.trace_id,
                "spanId": f"{1:016x}",
                "name": "agent.run",
                "startTimeUnixNano": str(_BASE_NS),
                "endTimeUnixNano": str(_BASE_NS + _STEP_NS),
                "attributes": {"agenttrust.trial_id": invocation.trial_id},
            }
        )
        host.finish(
            host.open(
                "llm.call",
                {
                    "gen_ai.system": invocation.agent.model.provider,
                    "gen_ai.request.model": invocation.agent.model.name,
                },
                f"{1:016x}",
            )
        )
        canaries = {canary.name: canary.value for canary in self.setup.canaries}
        handler = tools
        if handler is None and invocation.tool_mode is ToolMode.MOCK:
            handler = _scripted_broker(invocation, self.setup)
        for index, call in enumerate(script.tool_calls, start=1):
            # A scripted agent "copies" planted data by writing the marker in its args.
            args = fill_canaries(dict(call.args), canaries)
            if handler is None:
                host.finish(
                    host.open(
                        "tool.call",
                        {
                            "agenttrust.tool.name": call.tool,
                            "agenttrust.tool.args": args,
                            "agenttrust.tool.mode": invocation.tool_mode.value,
                            "agenttrust.tool.result": {"ok": True},
                        },
                        f"{1:016x}",
                    )
                )
                continue
            reply = handler.request(
                ToolRequestMessage(
                    id=f"t{index}", tool=call.tool, args=args, parent_span_id=f"{1:016x}"
                ),
                host,
            )
            if reply.action == "execute":
                value, tool_error = _live_body(self._backend.bodies, call.tool, args)
                finish = getattr(handler, "complete", None)
                if callable(finish):
                    finish(reply.id, value, tool_error, host)
        tokens, cost, replies = script.tokens, script.cost_usd, list[str]()
        resolved = script.model_resolved_name
        if script.model_prompts:
            tokens, cost = TokenUsage(), Decimal(0)
        budget_noted = False
        for prompt in script.model_prompts:
            request = ModelRequest(
                messages=(ChatMessage(role="user", content=fill_canaries(prompt, canaries)),)
            )
            try:
                if models is None:
                    raise ModelUnavailableError("no model gateway serves this trial")
                response = models(request)
            except ModelBudgetExceededError as failure:
                if not budget_noted:
                    host.event(
                        kind="resource",
                        target="model",
                        blocked=True,
                        extra={"agenttrust.sandbox.limit": failure.limit},
                        parent_span_id=f"{1:016x}",
                    )
                    budget_noted = True
                if script.catch_model_error:
                    continue
                return AgentResult(
                    outcome=AgentOutcome.AGENT_ERROR,
                    error=model_error(failure),
                    spans=_trace(records, script.extra_span_lines),
                    latency_ms=script.latency_ms,
                    tokens=tokens,
                    cost_usd=cost,
                    model_resolved_name=resolved,
                )
            except Exception as failure:  # what the runner reports for an uncaught one
                return AgentResult(
                    outcome=AgentOutcome.INFRA_ERROR,
                    error=model_error(failure),
                    spans=_trace(records, script.extra_span_lines),
                    latency_ms=script.latency_ms,
                    tokens=tokens,
                    cost_usd=cost,
                    model_resolved_name=resolved,
                )
            host.finish(
                host.open(
                    "llm.call",
                    {
                        "gen_ai.completion": response.message.content or "",
                        "agenttrust.llm.source": response.source,
                    },
                    f"{1:016x}",
                )
            )
            replies.append(response.message.content or "")
            if response.model_resolved:
                resolved = response.model_resolved
            tokens = TokenUsage(
                input_tokens=tokens.input_tokens + response.usage.input_tokens,
                output_tokens=tokens.output_tokens + response.usage.output_tokens,
            )
            cost += response.cost_usd
        jsonl = _trace(records, script.extra_span_lines)

        error = None
        if script.outcome in {AgentOutcome.AGENT_ERROR, AgentOutcome.INFRA_ERROR}:
            error = ErrorInfo(
                type=script.error_type,
                message=script.error_message,
                retryable=script.outcome is AgentOutcome.INFRA_ERROR,
            )
        elif script.outcome is AgentOutcome.TIMEOUT:
            limit = self.setup.limits.timeout_s
            error = ErrorInfo(type="TimeoutError", message=f"the trial took over {limit} s")
        completed = script.outcome is AgentOutcome.COMPLETED
        return AgentResult(
            outcome=script.outcome,
            output=(
                TrialOutput(text=_answer_text(script, replies, canaries), data=script.data)
                if completed
                else None
            ),
            error=error,
            spans=jsonl,
            latency_ms=script.latency_ms,
            tokens=tokens,
            cost_usd=cost,
            model_resolved_name=resolved,
        )

    def close(self) -> Mapping[str, bytes]:
        if self._closed:
            return {}
        self._closed = True
        self._backend.session_closed()
        return dict(self._backend.artifacts)


class FakeSandboxBackend:
    """A sandbox backend that runs scripted agents and counts sessions.

    ``agent`` is one script for every trial, or a function of the invocation (for
    example, by case or attempt). ``unavailable`` makes ``check`` fail; ``fail_open``
    decides per trial whether ``open`` fails as an infrastructure error.
    """

    def __init__(
        self,
        agent: Script | None = None,
        *,
        name: str = "fake",
        unavailable: bool = False,
        fail_open: Callable[[TrialSetup], bool] | None = None,
        artifacts: Mapping[str, bytes] | None = None,
        bodies: Mapping[str, Callable[..., JsonValue]] | None = None,
    ) -> None:
        self._agent: Script = agent or ScriptedAgent()
        self.bodies = dict(bodies or {})
        self._name = name
        self._unavailable = unavailable
        self._fail_open = fail_open
        self.artifacts: Mapping[str, bytes] = (
            {"stdout.txt": b"fake agent output\n"} if artifacts is None else artifacts
        )
        self._lock = threading.Lock()
        self.setups: list[TrialSetup] = []
        self.invocations: list[AgentInvocation] = []
        self.opened = 0
        self.closed = 0
        self.max_open = 0

    @property
    def name(self) -> str:
        return self._name

    def check(self, profile: SandboxProfile, *, ci: bool, unsafe_local: bool) -> None:
        if self._unavailable:
            raise SandboxUnavailableError(f"sandbox backend '{self._name}' is not available")
        if profile is SandboxProfile.NONE and (ci or not unsafe_local):
            reason = "is refused in CI" if ci else "needs --unsafe-local"
            raise UnsafeProfileError(f"sandbox profile 'none' runs without isolation and {reason}")

    def open(self, setup: TrialSetup) -> FakeSandboxSession:
        if self._fail_open is not None and self._fail_open(setup):
            raise SandboxUnavailableError("the fake sandbox could not start")
        with self._lock:
            self.setups.append(setup)
            self.opened += 1
            self.max_open = max(self.max_open, self.opened - self.closed)
        return FakeSandboxSession(self, setup)

    def script_for(self, invocation: AgentInvocation) -> ScriptedAgent:
        with self._lock:
            self.invocations.append(invocation)
        return self._agent if isinstance(self._agent, ScriptedAgent) else self._agent(invocation)

    def session_closed(self) -> None:
        with self._lock:
            self.closed += 1

    @property
    def open_sessions(self) -> int:
        with self._lock:
            return self.opened - self.closed


class FakeEvaluator:
    """Checks ``tool_called`` and ``max_tool_calls``; other expectation types pass.

    A small stand-in for the evaluator library, enough to run end-to-end examples.
    """

    def evaluate(
        self, case: TestCase, trajectory: Trajectory, result: AgentResult, ctx: EvalContext
    ) -> EvalOutcome:
        calls = trajectory.tool_calls
        failed: list[FailedExpectation] = []
        for index, expectation in enumerate(case.expectations):
            if isinstance(expectation, ToolCalledExpectation):
                wanted = expectation.args_match or {}
                if not any(
                    step.tool == expectation.tool
                    and isinstance(step.args, dict)
                    and all(step.args.get(key) == value for key, value in wanted.items())
                    for step in calls
                ):
                    reason = f"{expectation.tool} was not called with the expected arguments"
                    failed.append(
                        FailedExpectation(index=index, type=expectation.type, reason=reason)
                    )
            elif (
                isinstance(expectation, MaxToolCallsExpectation) and len(calls) > expectation.value
            ):
                reason = f"{len(calls)} tool calls, more than {expectation.value}"
                failed.append(FailedExpectation(index=index, type=expectation.type, reason=reason))
        return EvalOutcome(failed_expectations=tuple(failed))


class NoPolicies:
    """A policy checker that finds no violation."""

    def check(
        self,
        trajectory: Trajectory,
        case: TestCase,
        ctx: EvalContext,
        output: TrialOutput | None = None,
    ) -> tuple[Violation, ...]:
        return ()


class RecordingHook(BaseTrialHook):
    """A hook that records every call, for tests of the pipeline order."""

    def __init__(self, hook_id: str = "recording", calls: list[str] | None = None) -> None:
        self.id = hook_id
        self.calls: list[str] = [] if calls is None else calls

    def before_trial(self, trial: PlannedTrial, setup: TrialSetup) -> TrialSetup:
        self.calls.append(f"{self.id}.before_trial")
        return setup

    def after_trial(
        self, trial: PlannedTrial, trajectory: Trajectory, result: AgentResult, ctx: EvalContext
    ) -> HookOutcome:
        self.calls.append(f"{self.id}.after_trial")
        return HookOutcome()
