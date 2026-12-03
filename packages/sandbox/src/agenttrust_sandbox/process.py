"""Talk to one agent runner process: send the request, read its messages, end it.

The runner reads one ``RunnerRequest`` line from its standard input and answers with
``ready``, ``span``… and ``result`` lines on its standard output, which it keeps for the
protocol; the agent's own output goes to standard error and becomes ``agent.log``. A
``model_request`` is answered in a worker thread, with a ``model_reply`` line on the
runner's standard input, which stays open until the run ends.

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
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass
from typing import IO, Final

from pydantic import ValidationError

from agenttrust_core.errors import ModelUnavailableError
from agenttrust_core.harness.pipeline import MAX_TRACE_BYTES
from agenttrust_core.harness.ports import ModelHandler
from agenttrust_core.llm.gateway import model_error
from agenttrust_core.models.domain import ErrorInfo
from agenttrust_core.models.execution import (
    MAX_MESSAGE_BYTES,
    AgentOutcome,
    AgentResult,
    ModelReplyMessage,
    ModelRequestMessage,
    ReadyMessage,
    ResultMessage,
    RunnerRequest,
    SpanMessage,
    parse_runner_message,
)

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
    kind: str  # "message", "invalid", "eof" or "infra"
    at: float
    message: ReadyMessage | SpanMessage | ModelRequestMessage | ResultMessage | None = None
    error: ErrorInfo | None = None


def _sandbox_event(index: int, target: str) -> str:
    return json.dumps(
        {
            "name": "sandbox.event",
            "spanId": f"sandbox-{index}",
            "attributes": {
                "agenttrust.sandbox.kind": "resource",
                "agenttrust.sandbox.target": target,
                "agenttrust.sandbox.blocked": True,
            },
        }
    )


def _error(kind: str, message: str, *, retryable: bool = False) -> ErrorInfo:
    return ErrorInfo(type=kind, message=message, code=f"sandbox.{kind}", retryable=retryable)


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
        self._events: queue.Queue[_Event] = queue.Queue()
        self._log = bytearray()
        self._log_dropped = 0
        self._readers: list[threading.Thread] = []
        self._ended = False
        self._stdin_lock = threading.Lock()
        self._stdin_open = True
        self._models: ModelHandler | None = None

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
        """Answer one model request on the runner's standard input."""
        try:
            if self._models is None:
                raise ModelUnavailableError("no model gateway serves this trial")
            reply = ModelReplyMessage(id=message.id, response=self._models(message.request))
        except Exception as error:  # the agent is told; the trial goes on
            info = model_error(error)
            if info.retryable:
                # A network failure, 429 or 5xx ends the trial. The harness opens a new
                # session and tries again; handing it to the agent would make a `failed`.
                self._events.put(_Event("infra", self._clock(), error=info))
                return
            reply = ModelReplyMessage(id=message.id, error=info)
        line = reply.model_dump_json().encode("utf-8") + b"\n"
        if len(line) > MAX_MESSAGE_BYTES:
            too_large = _error(
                "ModelReplyTooLarge",
                f"the model's answer takes {len(line)} bytes; the protocol limit is "
                f"{MAX_MESSAGE_BYTES}",
            )
            refused = ModelReplyMessage(id=message.id, error=too_large)
            line = refused.model_dump_json().encode("utf-8") + b"\n"
        self._write_stdin(line)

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
        self, request: RunnerRequest, timeout_s: float, models: ModelHandler | None = None
    ) -> AgentResult:
        """Send ``request`` and wait for the result, at most ``timeout_s`` seconds.

        ``models`` answers the agent's model calls; without it they fail as unavailable.
        """
        self._models = models
        started = self._clock()
        self._start(request)
        deadline = started + timeout_s
        ready_at: float | None = None
        spans: list[str] = []
        size = 0
        truncated = False
        while True:
            remaining = deadline - self._clock()
            try:
                event = self._events.get(timeout=max(remaining, 0)) if remaining > 0 else None
            except queue.Empty:
                event = None
            if event is not None and event.kind == "infra":
                self.end()
                return AgentResult(
                    outcome=AgentOutcome.INFRA_ERROR,
                    error=event.error,
                    spans=_join(spans),
                    latency_ms=self._latency(ready_at, event.at),
                )
            if event is None:  # out of time
                self.end()
                if ready_at is None:
                    return self._infra(f"the runner was not ready within {timeout_s:g} s")
                latency = self._latency(ready_at, self._clock())
                spans.append(_sandbox_event(len(spans), "time"))
                return AgentResult(
                    outcome=AgentOutcome.TIMEOUT,
                    error=ErrorInfo(
                        type="TimeoutError",
                        message=f"the trial took longer than {timeout_s:g} s",
                    ),
                    spans=_join(spans),
                    latency_ms=latency,
                )
            message = event.message
            if event.kind == "message" and isinstance(message, ReadyMessage):
                if ready_at is not None:
                    return self._broken(spans, ready_at, event.at)
                ready_at = event.at
            elif ready_at is None:  # anything but ready first is the platform's problem
                if event.kind == "eof":
                    code = self._exit_code()
                    self.end()
                    return self._infra(f"the runner exited with code {code} before it was ready")
                self.end()
                return self._infra("the runner broke the protocol before it was ready")
            elif isinstance(message, SpanMessage):
                line = json.dumps(message.span, separators=(",", ":"), ensure_ascii=False)
                size += len(line.encode("utf-8")) + 1
                if size <= self._max_trace_bytes:
                    spans.append(line)
                elif not truncated:
                    truncated = True
                    spans.append(_sandbox_event(len(spans), "spans"))
            elif isinstance(message, ModelRequestMessage):
                threading.Thread(target=self._serve, args=(message,), daemon=True).start()
            elif isinstance(message, ResultMessage):
                self._finish()
                return message.agent_result(
                    spans=_join(spans), latency_ms=self._latency(ready_at, event.at)
                )
            elif event.kind == "eof":
                error = self._exit_error()
                self.end()
                return AgentResult(
                    outcome=AgentOutcome.AGENT_ERROR,
                    error=error,
                    spans=_join(spans),
                    latency_ms=self._latency(ready_at, event.at),
                )
            else:  # invalid message after ready
                return self._broken(spans, ready_at, event.at)

    def _broken(self, spans: list[str], ready_at: float, at: float) -> AgentResult:
        self.end()
        return AgentResult(
            outcome=AgentOutcome.AGENT_ERROR,
            error=_error("ProtocolError", "the agent process broke the runner protocol"),
            spans=_join(spans),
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
