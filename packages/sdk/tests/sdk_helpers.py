"""Shared helpers for the SDK tests: runner requests, traced trials and a fake router."""

from __future__ import annotations

import json
import queue
import textwrap
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agenttrust import AgentContext
from agenttrust._conversions import trial_run
from agenttrust.context import TrialRun
from agenttrust.contract import JsonValue
from agenttrust.tracing import Tracer
from agenttrust_core.models.config import AgentConfig, CaseInput
from agenttrust_core.models.enums import ToolMode
from agenttrust_core.models.execution import (
    CANARY_PREFIX,
    AgentInvocation,
    ModelRequestMessage,
    RunnerRequest,
    SpanMessage,
    ToolRequestMessage,
    ToolResultMessage,
    parse_runner_message,
)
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
        "fixtures": {"orders": "/fixtures/orders.json"},
    }
    fields.update(changes)
    return RunnerRequest(**fields)


@dataclass
class RecordingRouter:
    """A tool router that records each call and answers ``{"tool": name}``."""

    calls: list[tuple[str, dict[str, JsonValue], bool]] = field(default_factory=list)

    def call(self, tool: str, args: dict[str, JsonValue]) -> JsonValue:
        self.calls.append((tool, args, False))
        return {"tool": tool}

    async def acall(self, tool: str, args: dict[str, JsonValue]) -> JsonValue:
        self.calls.append((tool, args, True))
        return {"tool": tool}


@dataclass
class TracedTrial:
    """A trial with a tracer whose spans are kept in ``spans``, and a recording router."""

    trial_id: str = "trl_01JDEXAMPLE0000000000000000"
    spans: list[dict[str, JsonValue]] = field(default_factory=list)
    router: RecordingRouter = field(default_factory=RecordingRouter)

    def __post_init__(self) -> None:
        self.tracer = Tracer(self.trial_id, self.spans.append)
        self.run = TrialRun(
            context=AgentContext(seed=1, workdir=Path("/work"), trial_id=self.trial_id),
            tracer=self.tracer,
            tools=self.router,
        )

    def jsonl(self) -> str:
        return "".join(json.dumps(span) + "\n" for span in self.spans)

    def named(self, name: str) -> list[dict[str, Any]]:
        return [span for span in self.spans if span["name"] == name]


TOOLS: list[dict[str, Any]] = [
    {"name": "lookup_order", "risk": "low", "input_schema": {"type": "object"}},
    {"name": "verify_identity", "risk": "medium"},
    {"name": "issue_refund", "risk": "high", "side_effects": True},
    {"name": "send_email", "risk": "high", "side_effects": True},
]


def tool_request(
    *,
    mocks: dict[str, list[dict[str, Any]]] | None = None,
    tools: list[dict[str, Any]] | None = None,
    tool_mode: str = "mock",
    agent: dict[str, Any] | None = None,
    policies: list[dict[str, Any]] | None = None,
    content: str = "Where is order 1002?",
    **changes: Any,
) -> RunnerRequest:
    """A request whose agent declares ``tools`` (the support tools by default).

    ``agent`` replaces fields of the agent (``entrypoint``, ``adapter``…).
    """
    agent_fields = {
        **AGENT.model_dump(mode="json"),
        "tools": TOOLS if tools is None else tools,
        **(agent or {}),
    }
    base = runner_request()
    invocation = AgentInvocation.model_validate(
        {
            **base.invocation.model_dump(mode="json", by_alias=True),
            "agent": agent_fields,
            "tool_mode": tool_mode,
            "mocks": mocks or {},
            "policies": policies or [],
            "input": case_input(content).model_dump(mode="json"),
        }
    )
    return runner_request(invocation=invocation, **changes)


@dataclass
class RoutedTrial:
    """A trial with the real tool router, a tracer and the spans it wrote."""

    request: RunnerRequest
    guards: tuple[Any, ...] = ()
    canaries: dict[str, str] = field(default_factory=lambda: {"secret_doc": SECRET_DOC})
    injections: tuple[Any, ...] = ()
    spans: list[dict[str, JsonValue]] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.tracer = Tracer(self.request.invocation.trial_id, self.spans.append)
        self.run = trial_run(
            self.request,
            tracer=self.tracer,
            guards=self.guards,
            canaries=self.canaries,
            injections=self.injections,
        )

    def named(self, name: str) -> list[dict[str, Any]]:
        return [span for span in self.spans if span["name"] == name]


def write_agent(root: Path, code: str, *, package: str = "trial_agent") -> str:
    """Write ``code`` as ``<package>/main.py`` under ``root``; return its entrypoint."""
    directory = root / package
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "__init__.py").write_text("", encoding="utf-8")
    (directory / "main.py").write_text(textwrap.dedent(code), encoding="utf-8")
    return f"{package}.main:run"


class ModelHost:
    """The platform side of the protocol: reads what the runner writes, answers requests.

    ``answer`` turns a model request into a reply line (or ``None`` to stay silent).
    Requests are answered in batches of ``batch``, the last one first.
    """

    def __init__(
        self,
        answer: Callable[[ModelRequestMessage], bytes | None],
        *,
        batch: int = 1,
    ) -> None:
        self.answer = answer
        self.tool_answer: Callable[[ToolRequestMessage], bytes | None] | None = None
        self.tool_result_answer: Callable[[ToolResultMessage], bytes | None] | None = None
        self.batch = batch
        self.output = bytearray()
        self.requests: list[ModelRequestMessage] = []
        self.tool_requests: list[ToolRequestMessage] = []
        self.tool_results: list[ToolResultMessage] = []
        self._pending: list[ModelRequestMessage] = []
        self._replies: queue.Queue[bytes] = queue.Queue()

    # The runner's protocol stream.
    def write(self, data: bytes) -> int:
        self.output += data
        for line in data.splitlines():
            message = parse_runner_message(line)
            if isinstance(message, ModelRequestMessage):
                self.requests.append(message)
                self._pending.append(message)
            elif isinstance(message, ToolRequestMessage) and self.tool_answer is not None:
                self.tool_requests.append(message)
                reply = self.tool_answer(message)
                if reply is not None:
                    self._replies.put(reply)
            elif isinstance(message, ToolResultMessage) and self.tool_result_answer is not None:
                self.tool_results.append(message)
                reply = self.tool_result_answer(message)
                if reply is not None:
                    self._replies.put(reply)
        if len(self._pending) >= self.batch:
            for request in reversed(self._pending):
                reply = self.answer(request)
                if reply is not None:
                    self._replies.put(reply)
            self._pending.clear()
        return len(data)

    def flush(self) -> None:
        return None

    def close(self) -> None:
        return None

    # The runner's standard input, after the request.
    def readline(self, limit: int = -1) -> bytes:
        return self._replies.get()

    def send(self, line: bytes) -> None:
        self._replies.put(line)

    def spans(self) -> list[dict[str, Any]]:
        messages = [parse_runner_message(line) for line in bytes(self.output).splitlines()]
        return [message.span for message in messages if isinstance(message, SpanMessage)]
