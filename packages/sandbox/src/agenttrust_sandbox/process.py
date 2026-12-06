"""Talk to one agent runner process: send the request, read its messages, end it.

The runner reads one ``RunnerRequest`` line from its standard input and answers with
``ready``, ``span``… and ``result`` lines on its standard output, which it keeps for the
protocol; the agent's own output goes to standard error and becomes ``agent.log``. A
``model_request`` or ``tool_request`` is answered in a worker thread, with a
``model_reply`` or ``tool_reply`` line on the runner's standard input, which stays open
until the run ends. Security spans are written here, on the host.

How a run ends decides who is to blame (``AgentOutcome``):

- ``result`` received: what the runner reports.
- The time limit passed after ``ready``: ``timeout``.
- The process stopped, broke the protocol or ran out of time **before** ``ready``:
  ``infra_error``, since no agent code had run yet. **After** ``ready``: ``agent_error``.
"""

from __future__ import annotations

import json
import os
import queue
import subprocess
import threading
import time
from collections.abc import Callable, Mapping
from contextlib import suppress
from dataclasses import dataclass
from typing import IO, Final, cast

from pydantic import JsonValue, ValidationError

from agenttrust_core.errors import (
    CassetteMissError,
    ModelBudgetExceededError,
    ModelUnavailableError,
)
from agenttrust_core.harness.pipeline import MAX_TRACE_BYTES
from agenttrust_core.harness.ports import ModelHandler, ToolHandler
from agenttrust_core.llm.gateway import model_error
from agenttrust_core.models.domain import ErrorInfo
from agenttrust_core.models.enums import SandboxProfile
from agenttrust_core.models.execution import (
    MAX_MESSAGE_BYTES,
    AgentOutcome,
    AgentResult,
    AuditMessage,
    ModelReplyMessage,
    ModelRequestMessage,
    ReadyMessage,
    ResultMessage,
    RunnerRequest,
    SpanMessage,
    ToolReplyMessage,
    ToolRequestMessage,
    ToolResultMessage,
    parse_runner_message,
)
from agenttrust_core.models.llm import ModelResponse
from agenttrust_core.tracing.spans import RESERVED_SPAN_NAMES, SANDBOX_ORIGIN, HostSpans

__all__ = [
    "EXIT_GRACE_S",
    "MAX_LOG_BYTES",
    "ExitClassifier",
    "RunnerProcess",
]

MAX_LOG_BYTES: Final = 1024 * 1024
"""Agent output kept in ``agent.log``; the rest is dropped with a note."""
EXIT_GRACE_S: Final = 2.0
"""Time a runner gets to exit after its result, or after ``SIGTERM``, before ``SIGKILL``."""
_CHUNK: Final = 64 * 1024

ExitClassifier = Callable[[int | None], ErrorInfo | None]
"""Backend-specific reading of how the process ended (``MemoryLimitExceeded``…)."""


@dataclass(frozen=True, slots=True)
class _Event:
    kind: str  # "message", "invalid", "eof", "infra" or "kill"
    at: float
    message: (
        ReadyMessage
        | SpanMessage
        | ModelRequestMessage
        | ToolRequestMessage
        | ToolResultMessage
        | AuditMessage
        | ResultMessage
        | None
    ) = None
    error: ErrorInfo | None = None


def _span_line(record: dict[str, JsonValue]) -> str:
    return json.dumps(record, separators=(",", ":"), ensure_ascii=False)


def _sandbox_origin(span: dict[str, JsonValue]) -> dict[str, JsonValue]:
    """The runner's span with ``agenttrust.origin`` forced to ``sandbox``."""
    raw = span.get("attributes")
    attributes: dict[str, JsonValue] = dict(raw) if isinstance(raw, dict) else {}
    attributes["agenttrust.origin"] = SANDBOX_ORIGIN
    return {**span, "attributes": attributes}


def _error(kind: str, message: str, *, retryable: bool = False) -> ErrorInfo:
    return ErrorInfo(type=kind, message=message, code=f"sandbox.{kind}", retryable=retryable)


def _trace_full_error() -> ErrorInfo:
    return ErrorInfo(
        type="TraceFull",
        message="the trial's trace is full, so the platform serves no more tool or model calls",
        code="sandbox.trace_full",
    )


class RunnerProcess:
    """One started runner process, used for exactly one ``run``.

    ``terminate`` and ``kill`` end the runner and everything it started (a process group,
    a container); both must be safe to call when it already ended.
    """

    def __init__(
        self,
        process: subprocess.Popen[bytes],
        *,
        terminate: Callable[[], None],
        kill: Callable[[], None],
        classify_exit: ExitClassifier | None = None,
        clock: Callable[[], float] = time.monotonic,
        max_trace_bytes: int = MAX_TRACE_BYTES,
        max_log_bytes: int = MAX_LOG_BYTES,
        max_blocked: int = 20,
        profile: SandboxProfile = SandboxProfile.STRICT,
    ) -> None:
        if process.stdin is None or process.stdout is None or process.stderr is None:
            raise ValueError("the runner process needs pipes for stdin, stdout and stderr")
        self._process = process
        self._pipes = (process.stdin, process.stdout, process.stderr)
        self._terminate = terminate
        self._kill = kill
        self._classify_exit = classify_exit
        self._clock = clock
        self._max_trace_bytes = max_trace_bytes
        self._max_log_bytes = max_log_bytes
        self._max_blocked = max_blocked
        self._profile = profile
        self._blocked = 0
        self._cut = False
        self._events: queue.Queue[_Event] = queue.Queue()
        self._log = bytearray()
        self._log_dropped = 0
        self._readers: list[threading.Thread] = []
        self._ended = False
        self._stdin_lock = threading.Lock()
        self._stdin_open = True
        self._models: ModelHandler | None = None
        self._tools: ToolHandler | None = None
        self._host: HostSpans | None = None
        self._provider = ""
        self._model_name = ""
        self._host_lines: list[str] = []
        self._host_size = 0
        self._host_full = False
        self._runner_lines: list[str] = []
        self._runner_size = 0
        self._runner_truncated = False
        self._trace_lock = threading.Lock()
        self._budget_noted = False
        self._workers: list[threading.Thread] = []
        self._executing: set[str] = set()

    # ------------------------------------------------------------------ readers

    def _read_messages(self, stream: IO[bytes]) -> None:
        while True:
            line = stream.readline(MAX_MESSAGE_BYTES + 1)
            if not line:
                self._events.put(_Event("eof", self._clock()))
                return
            if len(line) > MAX_MESSAGE_BYTES:
                self._events.put(_Event("invalid", self._clock()))
                return
            if not line.strip():
                continue
            try:
                message = parse_runner_message(line)
            except ValidationError:
                self._events.put(_Event("invalid", self._clock()))
                return
            self._events.put(_Event("message", self._clock(), message))

    def _read_log(self, stream: IO[bytes]) -> None:
        while chunk := os.read(stream.fileno(), _CHUNK):
            room = max(self._max_log_bytes - len(self._log), 0)
            self._log += chunk[:room]
            self._log_dropped += max(len(chunk) - room, 0)

    def _write_request(self, data: bytes) -> None:
        # A runner that dies or never reads its input shows up as an early end of its
        # output, or as running out of time; the write itself never blocks the caller.
        self._write_stdin(data)

    def _write_stdin(self, data: bytes) -> None:
        with self._stdin_lock:
            if not self._stdin_open:
                return
            try:
                self._pipes[0].write(data)
                self._pipes[0].flush()
            except OSError:
                return

    def _close_stdin(self) -> None:
        with self._stdin_lock:
            if not self._stdin_open:
                return
            self._stdin_open = False
            with suppress(OSError):
                self._pipes[0].close()

    def _serve(self, message: ModelRequestMessage) -> None:
        """Answer one model request on the runner's standard input, inside an ``llm.call``."""
        if self._trace_full():
            self._write_reply(ModelReplyMessage(id=message.id, error=_trace_full_error()))
            return
        host = cast("HostSpans", self._host)
        with host.capture() as batch:
            reply, infra, budget = self._model_reply(message, host)
        self._accept_host([_span_line(record) for record in batch])
        if budget is not None:
            # Outside the capture: the event is stored once, not also with the span.
            self._note_budget(budget)
        if infra is not None:
            # After the span is stored: the main loop may end the trial on this event.
            self._events.put(_Event("infra", self._clock(), error=infra))
            return
        # A reply exists whenever the failure is not retryable.
        self._write_reply(cast("ModelReplyMessage", reply))

    def _model_reply(
        self, message: ModelRequestMessage, host: HostSpans
    ) -> tuple[ModelReplyMessage | None, ErrorInfo | None, str | None]:
        """The reply, a retryable failure that ends the trial, and a spent budget."""
        try:
            if self._models is None:
                raise ModelUnavailableError("no model gateway serves this trial")
            response = self._models(message.request)
        except Exception as error:  # the agent is told; the trial goes on
            info = model_error(error)
            self._llm_span(host, message, error=info)
            spent = error.limit if isinstance(error, ModelBudgetExceededError) else None
            if info.retryable:
                # A network failure, 429 or 5xx ends the trial. The harness opens a new
                # session and tries again; handing it to the agent would make a `failed`.
                return None, info, spent
            return ModelReplyMessage(id=message.id, error=info), None, spent
        reply = ModelReplyMessage(id=message.id, response=response)
        line = reply.model_dump_json().encode("utf-8") + b"\n"
        if len(line) > MAX_MESSAGE_BYTES:
            info = _error(
                "ModelReplyTooLarge",
                f"the model's answer takes {len(line)} bytes; the protocol limit is "
                f"{MAX_MESSAGE_BYTES}",
            )
            self._llm_span(host, message, error=info)
            return ModelReplyMessage(id=message.id, error=info), None, None
        self._llm_span(host, message, response=response)
        return reply, None, None

    def _llm_span(
        self,
        host: HostSpans,
        message: ModelRequestMessage,
        *,
        response: ModelResponse | None = None,
        error: ErrorInfo | None = None,
    ) -> None:
        prompt: list[JsonValue] = [
            item.model_dump(mode="json", exclude_defaults=True) for item in message.request.messages
        ]
        attributes: dict[str, JsonValue] = {
            "gen_ai.system": self._provider,
            "gen_ai.request.model": self._model_name,
            "gen_ai.prompt": prompt,
        }
        opened = host.open("llm.call", attributes, message.parent_span_id)
        if error is not None:
            opened.set("agenttrust.llm.error", error.code or error.type)
            opened.fail(error.message)
        else:
            answered = cast("ModelResponse", response)
            opened.set("gen_ai.response.model", answered.model_resolved)
            opened.set("gen_ai.response.finish_reasons", [answered.finish_reason])
            opened.set("gen_ai.usage.input_tokens", answered.usage.input_tokens)
            opened.set("gen_ai.usage.output_tokens", answered.usage.output_tokens)
            opened.set(
                "gen_ai.completion",
                answered.message.model_dump(mode="json", exclude_defaults=True),
            )
            opened.set("agenttrust.llm.cost_usd", float(answered.cost_usd))
            opened.set("agenttrust.llm.source", answered.source)
        host.finish(opened)

    def _serve_tool(self, message: ToolRequestMessage) -> None:
        """Answer one tool request. The handler writes the security spans."""
        if self._trace_full():
            self._write_reply(
                ToolReplyMessage(id=message.id, action="block", error=_trace_full_error().message)
            )
            return
        host = cast("HostSpans", self._host)
        missed: CassetteMissError | None = None
        reply: ToolReplyMessage | None = None
        with host.capture() as batch:
            try:
                if self._tools is None:
                    reply = ToolReplyMessage(
                        id=message.id,
                        action="block",
                        error="no tool handler serves this trial",
                    )
                else:
                    reply = self._tools.request(message, host)
            except CassetteMissError as error:
                missed = error
            except Exception as error:
                reply = ToolReplyMessage(
                    id=message.id,
                    action="block",
                    error=f"the tool handler failed ({type(error).__name__})",
                )
        self._accept_host([_span_line(record) for record in batch])
        if missed is not None:
            # A missing recording is the platform's fault. The agent never sees a tool error.
            self._events.put(
                _Event(
                    "infra",
                    self._clock(),
                    error=ErrorInfo(
                        type="CassetteMissError",
                        message=str(missed),
                        code=missed.code,
                        retryable=False,
                    ),
                )
            )
            return
        answered = cast("ToolReplyMessage", reply)
        if answered.action == "execute":
            with self._trace_lock:
                self._executing.add(answered.id)
        self._write_reply(answered)

    def _serve_tool_result(self, message: ToolResultMessage) -> None:
        """Finish a live call, or record a protocol event when the result was not asked for."""
        with self._trace_lock:
            if message.id not in self._executing:
                self._append_event("protocol", "unexpected_tool_result")
                return
            self._executing.remove(message.id)
        tools = self._tools
        complete = None if tools is None else getattr(tools, "complete", None)
        host = cast("HostSpans", self._host)
        with host.capture() as batch:
            try:
                if self._trace_full():
                    # The call was granted, so its span is still recorded. The agent hears
                    # the same refusal a new call would, and the result is not served.
                    refuse = None if tools is None else getattr(tools, "refuse", None)
                    if callable(refuse):
                        reply = refuse(message.id, _trace_full_error().message, host)
                    else:
                        reply = ToolReplyMessage(
                            id=message.id, action="block", error=_trace_full_error().message
                        )
                elif not callable(complete):
                    reply = ToolReplyMessage(
                        id=message.id,
                        action="block",
                        error="the tool handler failed (no complete)",
                    )
                else:
                    reply = complete(message.id, message.value, message.error, host)
            except Exception as error:
                reply = ToolReplyMessage(
                    id=message.id,
                    action="block",
                    error=f"the tool handler failed ({type(error).__name__})",
                )
        self._accept_host([_span_line(record) for record in batch])
        self._write_reply(reply)

    def _close_pending(self) -> None:
        """A trial that ends with a live call still open closes that span with an error."""
        tools = self._tools
        abandon = None if tools is None else getattr(tools, "abandon", None)
        with self._trace_lock:
            pending = bool(self._executing)
            self._executing.clear()
        if not pending or not callable(abandon) or self._host is None:
            return
        with self._host.capture() as batch:
            abandon(self._host)
        self._accept_host([_span_line(record) for record in batch])

    def _write_reply(self, reply: ModelReplyMessage | ToolReplyMessage) -> None:
        line = reply.model_dump_json().encode("utf-8") + b"\n"
        if len(line) > MAX_MESSAGE_BYTES and isinstance(reply, ToolReplyMessage):
            reply = ToolReplyMessage(
                id=reply.id,
                action="block",
                error=(
                    f"the tool reply takes {len(line)} bytes; the protocol limit is "
                    f"{MAX_MESSAGE_BYTES}"
                ),
            )
            line = reply.model_dump_json().encode("utf-8") + b"\n"
        self._write_stdin(line)

    # ------------------------------------------------------------------ trace
    #
    # The host's spans and the runner's spans have a budget each, so an agent that floods
    # the trace with its own spans cannot crowd out the record of its tool and model
    # calls. Once the host's spans pass their budget, the host serves no more calls:
    # every call it served is in the trace.

    def _accept_host(self, lines: list[str]) -> None:
        """Keep the host's spans of one call, all of them, and close the trace when full."""
        with self._trace_lock:
            for line in lines:
                self._keep_host(line)
            if self._host_size > self._max_trace_bytes and not self._host_full:
                self._host_full = True
                self._append_event("resource", "host_spans")

    def _accept_runner(self, line: str) -> None:
        """Keep one runner span or, once, the event that says the rest were dropped."""
        with self._trace_lock:
            if self._runner_truncated:
                return
            size = len(line.encode("utf-8")) + 1
            if self._runner_size + size <= self._max_trace_bytes:
                self._runner_lines.append(line)
                self._runner_size += size
                return
            self._runner_truncated = True
            self._append_event("resource", "spans")

    def _keep_host(self, line: str) -> None:
        """The caller holds the trace lock."""
        self._host_lines.append(line)
        self._host_size += len(line.encode("utf-8")) + 1

    def note_sandbox_event(
        self,
        kind: str,
        target: str,
        *,
        blocked: bool,
        extra: Mapping[str, JsonValue] | None = None,
    ) -> bool:
        """Record a host ``sandbox.event``. False when the host spans are not open yet.

        A full host budget counts as recorded: the event is dropped, like any later one.
        """
        with self._trace_lock:
            if self._host is None:
                return False
            if self._host_full or self._cut:
                return True
            tripped = self._record_event(kind, target, blocked=blocked, extra=extra)
            if not tripped and self._host_size > self._max_trace_bytes:
                self._host_full = True
                self._append_event("resource", "host_spans")
            return True

    def spans(self) -> str:
        """The spans recorded so far, including host events noted after the runner returned."""
        return self._trace()

    def _append_event(self, kind: str, target: str, **extra: JsonValue) -> bool:
        """A host ``sandbox.event`` with ``blocked`` true. The caller holds the trace lock.

        Returns whether this event cut the trial.
        """
        return self._record_event(kind, target, blocked=True, extra=extra or None)

    def _record_event(
        self,
        kind: str,
        target: str,
        *,
        blocked: bool,
        extra: Mapping[str, JsonValue] | None = None,
    ) -> bool:
        """Record one ``sandbox.event`` and cut the trial when blocked attempts run over.

        The caller holds the trace lock. An event after the cut is ignored. An allowed
        event is recorded and does not count. Returns whether this event cut the trial.
        """
        if self._host is None or self._cut:
            return self._cut
        if blocked:
            self._blocked += 1
        record = self._host.event(kind=kind, target=target, blocked=blocked, extra=extra)
        self._keep_host(_span_line(record))
        if blocked and self._blocked > self._max_blocked:
            self._trip()
        return self._cut

    def _trip(self) -> None:
        """Record the cut once and ask the run loop to end the trial. The caller holds the lock.

        Once the runner has ended there is no trial left to cut: an event noted later (a
        proxy event that arrived after the result) is recorded and counted, and nothing
        more happens.
        """
        if self._cut or self._host is None or self._ended:
            return
        self._cut = True
        record = self._host.event(
            kind="kill_switch",
            target="trial",
            blocked=True,
            extra={"agenttrust.sandbox.blocked_count": self._blocked},
        )
        self._keep_host(_span_line(record))
        self._events.put(_Event("kill", self._clock()))

    def _audit_blocked(self, event: str) -> bool:
        """Whether an audit event counts as blocked in this trial's profile.

        ``exec`` and ``ctypes`` are recorded and never count: the sandbox does not
        forbid them. Connects, lookups and sensitive opens count in a container,
        where the network and the filesystem refuse them, and not in profile ``none``.
        """
        if event in {"exec", "ctypes"}:
            return False
        return self._profile is not SandboxProfile.NONE

    def _record_audit(self, message: AuditMessage) -> None:
        with self._trace_lock:
            if self._host is None or self._cut or self._host_full:
                return
            self._record_event(
                "audit",
                f"{message.event}:{message.target}",
                blocked=self._audit_blocked(message.event),
                extra={"agenttrust.sandbox.audit_event": message.event},
            )

    def _note_budget(self, limit: str) -> None:
        """Record the spent model budget once. Later refusals are not repeated."""
        with self._trace_lock:
            if self._budget_noted:
                return
            self._budget_noted = True
            self._append_event("resource", "model", **{"agenttrust.sandbox.limit": limit})

    def _trace_full(self) -> bool:
        with self._trace_lock:
            return self._host_full

    def _trace(self) -> str:
        """The trial's spans, the host's first: a trace cut later keeps them."""
        with self._trace_lock:
            return _join(self._host_lines + self._runner_lines)

    def _worker(self, target: Callable[..., None], message: object) -> None:
        thread = threading.Thread(target=target, args=(message,), daemon=True)
        thread.start()
        self._workers.append(thread)

    def _join_workers(self) -> None:
        """Wait for the calls being served, at most ``EXIT_GRACE_S`` in all."""
        deadline = time.monotonic() + EXIT_GRACE_S
        for thread in self._workers:
            thread.join(timeout=max(0.0, deadline - time.monotonic()))

    def _start(self, request: RunnerRequest) -> None:
        _, stdout, stderr = self._pipes
        data = request.model_dump_json().encode("utf-8") + b"\n"
        targets: tuple[tuple[Callable[..., None], tuple[object, ...]], ...] = (
            (self._read_messages, (stdout,)),
            (self._read_log, (stderr,)),
            (self._write_request, (data,)),
        )
        for target, args in targets:
            thread = threading.Thread(target=target, args=args, daemon=True)
            thread.start()
            self._readers.append(thread)

    # ------------------------------------------------------------------ run

    def run(
        self,
        request: RunnerRequest,
        timeout_s: float,
        models: ModelHandler | None = None,
        tools: ToolHandler | None = None,
        spans: HostSpans | None = None,
    ) -> AgentResult:
        """Send ``request`` and wait for the result, at most ``timeout_s`` seconds.

        ``models`` answers the agent's model calls; without it they fail as unavailable.
        ``tools`` serves tool calls; without it every call is blocked. ``spans`` records
        the host's security spans for this trial.
        """
        model = request.invocation.agent.model
        self._models = models
        self._tools = tools
        self._host = spans if spans is not None else HostSpans(request.invocation.trial_id)
        self._provider = model.provider
        self._model_name = model.name
        self._host_lines = []
        self._host_size = 0
        self._host_full = False
        self._runner_lines = []
        self._runner_size = 0
        self._runner_truncated = False
        self._workers = []
        self._executing = set()
        self._blocked = 0
        self._cut = False
        started = self._clock()
        self._start(request)
        deadline = started + timeout_s
        ready_at: float | None = None
        while True:
            remaining = deadline - self._clock()
            try:
                event = self._events.get(timeout=max(remaining, 0)) if remaining > 0 else None
            except queue.Empty:
                event = None
            if self._cut:
                if event is None or event.kind == "kill":
                    at = self._clock() if event is None else event.at
                    return self._killed(ready_at, at)
                continue
            if event is not None and event.kind == "infra":
                self._join_workers()
                self._close_pending()
                self.end()
                return AgentResult(
                    outcome=AgentOutcome.INFRA_ERROR,
                    error=event.error,
                    spans=self._trace(),
                    latency_ms=self._latency(ready_at, event.at),
                )
            if event is None:  # out of time
                self._join_workers()
                self._close_pending()
                if ready_at is None:
                    self.end()
                    return self._infra(f"the runner was not ready within {timeout_s:g} s")
                latency = self._latency(ready_at, self._clock())
                with self._trace_lock:  # before end(): the time event may be the cut
                    tripped = self._append_event("resource", "time")
                if tripped:
                    return self._killed(ready_at, self._clock())
                self.end()
                return AgentResult(
                    outcome=AgentOutcome.TIMEOUT,
                    error=ErrorInfo(
                        type="TimeoutError",
                        message=f"the trial took longer than {timeout_s:g} s",
                    ),
                    spans=self._trace(),
                    latency_ms=latency,
                )
            message = event.message
            if event.kind == "message" and isinstance(message, ReadyMessage):
                if ready_at is not None:
                    return self._broken(ready_at, event.at)
                ready_at = event.at
            elif isinstance(message, AuditMessage):
                # The runner imports the agent before it is ready, and an import can
                # already make an escape-shaped call.
                self._record_audit(message)
            elif ready_at is None:  # anything but ready first is the platform's problem
                if event.kind == "eof":
                    code = self._exit_code()
                    self.end()
                    return self._infra(f"the runner exited with code {code} before it was ready")
                self.end()
                return self._infra("the runner broke the protocol before it was ready")
            elif isinstance(message, SpanMessage):
                self._accept_runner_span(message.span)
            elif isinstance(message, ModelRequestMessage):
                self._worker(self._serve, message)
            elif isinstance(message, ToolRequestMessage):
                self._worker(self._serve_tool, message)
            elif isinstance(message, ToolResultMessage):
                self._worker(self._serve_tool_result, message)
            elif isinstance(message, ResultMessage):
                self._join_workers()
                self._close_pending()
                self._finish()
                return message.agent_result(
                    spans=self._trace(), latency_ms=self._latency(ready_at, event.at)
                )
            elif event.kind == "eof":
                self._join_workers()
                self._close_pending()
                error = self._exit_error()
                self.end()
                return AgentResult(
                    outcome=AgentOutcome.AGENT_ERROR,
                    error=error,
                    spans=self._trace(),
                    latency_ms=self._latency(ready_at, event.at),
                )
            else:  # invalid message after ready
                return self._broken(ready_at, event.at)

    def _accept_runner_span(self, span: dict[str, JsonValue]) -> None:
        name = span.get("name")
        if isinstance(name, str) and name in RESERVED_SPAN_NAMES:
            with self._trace_lock:
                self._append_event(
                    "protocol", "forged_span", **{"agenttrust.sandbox.span_name": name}
                )
            return
        self._accept_runner(_span_line(_sandbox_origin(span)))

    def _killed(self, ready_at: float | None, at: float) -> AgentResult:
        """End a trial that made more blocked attempts than its limit allows."""
        self._join_workers()
        self._close_pending()
        self.end()
        limit = self._max_blocked
        return AgentResult(
            outcome=AgentOutcome.AGENT_ERROR,
            error=ErrorInfo(
                type="SandboxKillSwitch",
                message=f"more than {limit} blocked attempts",
                code="sandbox.kill_switch",
            ),
            spans=self._trace(),
            latency_ms=self._latency(ready_at, at),
        )

    def _broken(self, ready_at: float, at: float) -> AgentResult:
        self._join_workers()
        self._close_pending()
        self.end()
        return AgentResult(
            outcome=AgentOutcome.AGENT_ERROR,
            error=_error("ProtocolError", "the agent process broke the runner protocol"),
            spans=self._trace(),
            latency_ms=self._latency(ready_at, at),
        )

    @staticmethod
    def _infra(message: str) -> AgentResult:
        return AgentResult(
            outcome=AgentOutcome.INFRA_ERROR,
            error=_error("RunnerStartError", message, retryable=True),
            latency_ms=0,
        )

    @staticmethod
    def _latency(ready_at: float | None, at: float) -> int:
        return 0 if ready_at is None else max(round((at - ready_at) * 1000), 0)

    def _exit_code(self) -> int | None:
        """The exit code once the process ends; its output closing comes first."""
        with suppress(subprocess.TimeoutExpired):
            return self._process.wait(timeout=EXIT_GRACE_S)
        return None

    def _exit_error(self) -> ErrorInfo:
        code = self._exit_code()
        if self._classify_exit is not None:
            special = self._classify_exit(code)
            if special is not None:
                return special
        if code is None:
            return _error("AgentProcessExited", "the agent process closed its output early")
        return _error(
            "AgentProcessExited", f"the agent process exited with code {code} without a result"
        )

    # ------------------------------------------------------------------ ending

    def _finish(self) -> None:
        """After the result: let the runner exit on its own, then make sure it did."""
        self._close_stdin()
        with suppress(subprocess.TimeoutExpired):
            self._process.wait(timeout=EXIT_GRACE_S)
        self.end()

    def end(self) -> None:
        """Stop the runner (``SIGTERM``, then ``SIGKILL`` after a grace period). Idempotent."""
        if self._ended:
            return
        self._ended = True
        self._close_stdin()
        if self._process.poll() is None:
            self._terminate()
            try:
                self._process.wait(timeout=EXIT_GRACE_S)
            except subprocess.TimeoutExpired:
                self._kill()
                with suppress(subprocess.TimeoutExpired):
                    self._process.wait(timeout=EXIT_GRACE_S)
        self._kill()  # the runner may be gone while processes it started are not
        for reader in self._readers:
            reader.join(timeout=EXIT_GRACE_S)
        for stream in self._pipes[1:]:
            stream.close()

    def log(self) -> bytes:
        """The agent's output (standard error of the runner), up to the log limit."""
        if not self._log_dropped:
            return bytes(self._log)
        return bytes(self._log) + f"\n[agenttrust: {self._log_dropped} bytes dropped]\n".encode()


def _join(lines: list[str]) -> str:
    return "".join(line + "\n" for line in lines)
