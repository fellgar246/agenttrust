"""The agent runner: the process the sandbox starts for each trial.

``python -m agenttrust.runner`` reads one ``RunnerRequest`` line on its standard input
and answers on its standard output, which it keeps for the protocol: ``ready``, then
one ``span`` per span as it ends, then ``result``. Before anything else it points file
descriptor 1 at standard error, so whatever the agent prints (or a subprocess writes)
lands in ``agent.log`` and cannot break the protocol.

Who is to blame for a failure:

- before ``ready`` (a bad request, a tool mode or policies the runner cannot serve) the
  runner exits with code 2 and the sandbox reports a platform error;
- after ``ready`` the agent's code is running: a missing entry point, an exception or an
  invalid return value is an agent error;
- a failure of the runner's own code after ``ready`` is still a platform error.
"""

from __future__ import annotations

import asyncio
import contextlib
import importlib
import inspect
import os
import sys
import threading
import traceback
from collections.abc import Awaitable, Callable, Iterator, Sequence
from pathlib import Path
from typing import IO, Any, Final, NoReturn

from pydantic import ValidationError

from agenttrust._conversions import (
    InvalidAgentOutputError,
    agent_input,
    trial_output,
    trial_run,
)
from agenttrust.context import TrialRun, activate, enter_runner_process
from agenttrust.contract import JsonValue
from agenttrust.tools import UnsupportedToolModeError
from agenttrust.tracing import MESSAGE_LIMIT_CHARS, Span, Tracer
from agenttrust_core.guards import ToolGuard
from agenttrust_core.models.domain import ErrorInfo
from agenttrust_core.models.execution import (
    MAX_MESSAGE_BYTES,
    AgentOutcome,
    ReadyMessage,
    ResultMessage,
    RunnerRequest,
    SpanMessage,
)

__all__ = [
    "ADAPTERS",
    "EXIT_BAD_REQUEST",
    "GUARD_FACTORY",
    "MAX_RESULT_BYTES",
    "EntrypointError",
    "ProtocolWriter",
    "RequestError",
    "load_entrypoint",
    "main",
    "open_protocol",
    "prepare_trial",
    "project_root",
    "read_request",
    "run_trial",
]

EXIT_BAD_REQUEST: Final = 2
MAX_RESULT_BYTES: Final = MAX_MESSAGE_BYTES - 1024
"""Largest result message, with room for the protocol line around it."""
ADAPTERS: Final = frozenset({"python"})
"""Agent adapters this runner serves; ``langgraph`` comes later."""
GUARD_FACTORY: Final = ("agenttrust_core.policy", "create_guards")
"""Where the runner finds the guards of a trial's policy sets."""


class RequestError(Exception):
    """The runner cannot serve the request; it exits before ``ready``."""


class EntrypointError(Exception):
    """The agent's entry point cannot be loaded."""


# --------------------------------------------------------------------------- protocol


class ProtocolWriter:
    """Writes protocol messages, one JSON line each, from any thread.

    If the sandbox stops reading (the trial was cut), later messages are dropped.
    """

    def __init__(self, stream: IO[bytes]) -> None:
        self._stream = stream
        self._lock = threading.Lock()
        self.broken = False

    def send(self, message: ReadyMessage | SpanMessage | ResultMessage) -> None:
        line = message.model_dump_json().encode("utf-8") + b"\n"
        with self._lock:
            if self.broken:
                return
            try:
                self._stream.write(line)
                self._stream.flush()
            except OSError:
                self.broken = True

    def span(self, span: dict[str, JsonValue]) -> None:
        self.send(SpanMessage(span=span))

    def close(self) -> None:
        with self._lock, contextlib.suppress(OSError):
            self._stream.close()


def open_protocol() -> IO[bytes]:
    """Keep standard output for the protocol and send file descriptor 1 to standard error.

    The protocol descriptor is not inherited by the agent's subprocesses.
    """
    protocol = os.dup(1)
    os.dup2(2, 1)
    return os.fdopen(protocol, "wb")


def read_request(stream: IO[bytes]) -> RunnerRequest:
    """The request line on ``stream``.

    Raises:
        RequestError: no line, a line over the protocol limit, or not a valid request.
    """
    line = stream.readline(MAX_MESSAGE_BYTES + 1)
    if not line.strip():
        raise RequestError("no request on standard input")
    if len(line) > MAX_MESSAGE_BYTES:
        raise RequestError(f"the request is longer than {MAX_MESSAGE_BYTES} bytes")
    try:
        return RunnerRequest.model_validate_json(line)
    except ValidationError as error:
        first = error.errors()[0]
        where = ".".join(str(part) for part in first["loc"]) or "request"
        raise RequestError(f"invalid request: {where}: {first['msg']}") from None


# --------------------------------------------------------------------------- preparing


def project_root() -> Path:
    """The read-only copy of the project, which the sandbox puts first on ``PYTHONPATH``."""
    entries = [entry for entry in os.environ.get("PYTHONPATH", "").split(os.pathsep) if entry]
    return Path(entries[0]) if entries else Path.cwd()


def _guards(request: RunnerRequest) -> Sequence[ToolGuard]:
    policies = request.invocation.policies
    if not policies:
        return ()
    module_name, factory_name = GUARD_FACTORY
    try:
        factory = getattr(importlib.import_module(module_name), factory_name)
    except (ImportError, AttributeError):
        raise RequestError(
            f"the trial has policies, but {module_name}.{factory_name} is not installed"
        ) from None
    try:
        guards: Sequence[ToolGuard] = tuple(factory(policies, project_root()))
    except Exception as error:
        raise RequestError(f"the trial's guards could not be built: {error}") from error
    return guards


def prepare_trial(request: RunnerRequest, writer: ProtocolWriter) -> TrialRun:
    """The trial ``request`` asks for, with its tracer, tool router and guards.

    Raises:
        RequestError: the runner cannot serve it (adapter, tool mode, policies).
    """
    adapter = request.invocation.agent.adapter
    if adapter not in ADAPTERS:
        raise RequestError(f"agent adapter '{adapter}' is not available in this runner")
    tracer = Tracer(request.invocation.trial_id, writer.span)
    try:
        return trial_run(request, tracer=tracer, guards=_guards(request))
    except UnsupportedToolModeError as error:
        raise RequestError(str(error)) from None


# --------------------------------------------------------------------------- running


def load_entrypoint(spec: str) -> Callable[..., Any]:
    """The callable ``module.path:attribute`` names.

    Raises:
        EntrypointError: the module or attribute is missing, importing the module failed,
            or the attribute is not callable.
    """
    module_name, _, attribute = spec.partition(":")
    try:
        target: Any = importlib.import_module(module_name)
    except Exception as error:
        traceback.print_exc()
        missing = error.name if isinstance(error, ModuleNotFoundError) else None
        if missing is not None and f"{module_name}.".startswith(f"{missing}."):
            raise EntrypointError(
                f"module '{module_name}' of entrypoint '{spec}' is not in the project"
            ) from None
        raise EntrypointError(
            f"importing '{module_name}' failed: {type(error).__name__}: {error}"
        ) from None
    for part in attribute.split("."):
        try:
            target = getattr(target, part)
        except AttributeError:
            raise EntrypointError(f"'{spec}' does not exist: no attribute '{part}'") from None
    if not callable(target):
        raise EntrypointError(f"'{spec}' is a {type(target).__name__}, not a callable")
    result: Callable[..., Any] = target
    return result


def _call_agent(entry: Callable[..., Any], *args: object) -> object:
    result = entry(*args)
    if inspect.isawaitable(result):
        awaitable: Awaitable[object] = result

        async def wait() -> object:
            return await awaitable

        return asyncio.run(wait())
    return result


def _agent_error(kind: str, message: str, code: str) -> ErrorInfo:
    return ErrorInfo(type=kind, message=message[:MESSAGE_LIMIT_CHARS], code=code)


def _failure(error: BaseException) -> ErrorInfo:
    if isinstance(error, EntrypointError):
        return _agent_error("EntrypointError", str(error), "agent.entrypoint")
    if isinstance(error, InvalidAgentOutputError):
        return _agent_error("InvalidAgentOutput", str(error), "agent.output")
    if isinstance(error, SystemExit):
        return _agent_error(
            "AgentExited", f"the agent called sys.exit({error.code!r})", "agent.exited"
        )
    traceback.print_exception(error)
    return _agent_error(type(error).__name__, str(error), "agent.exception")


def run_trial(request: RunnerRequest, trial: TrialRun) -> ResultMessage:
    """Run the agent once, inside the ``agent.run`` span, and say how it ended."""
    invocation = request.invocation
    tracer = trial.tracer
    try:
        inp = agent_input(invocation.input)
        attributes = {
            "agenttrust.run_id": invocation.run_id,
            "agenttrust.trial_id": invocation.trial_id,
            "agenttrust.seed": invocation.seed,
            "agenttrust.agent.name": invocation.agent.name,
        }
        with activate(trial), _span(tracer, attributes) as span:
            try:
                entry = load_entrypoint(invocation.agent.entrypoint or "")
                output = trial_output(_call_agent(entry, inp, trial.context))
            except BaseException as error:  # the agent's code failed, however it did
                failure = _failure(error)
                if span is not None:
                    span.fail(f"{failure.type}: {failure.message}")
                return ResultMessage(outcome=AgentOutcome.AGENT_ERROR, error=failure)
        return _within_limit(ResultMessage(outcome=AgentOutcome.COMPLETED, output=output))
    except Exception as error:  # the runner's own code failed: not the agent's fault
        traceback.print_exc()
        return ResultMessage(
            outcome=AgentOutcome.INFRA_ERROR,
            error=ErrorInfo(
                type="RunnerError",
                message=f"the agent runner failed: {type(error).__name__}: {error}"[
                    :MESSAGE_LIMIT_CHARS
                ],
                code="runner.error",
            ),
        )


def _within_limit(result: ResultMessage) -> ResultMessage:
    """``result``, or an agent error when the agent's output is too large to send."""
    size = len(result.model_dump_json().encode("utf-8"))
    if size <= MAX_RESULT_BYTES:
        return result
    return ResultMessage(
        outcome=AgentOutcome.AGENT_ERROR,
        error=_agent_error(
            "OutputTooLarge",
            f"the agent's output takes {size} bytes; the limit is {MAX_RESULT_BYTES}",
            "agent.output",
        ),
    )


@contextlib.contextmanager
def _span(tracer: Tracer | None, attributes: dict[str, object]) -> Iterator[Span | None]:
    if tracer is None:
        yield None
        return
    with tracer.span("agent.run", attributes) as span:
        yield span


# --------------------------------------------------------------------------- main


def _exit(code: int) -> NoReturn:
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(Exception):
            stream.flush()
    os._exit(code)  # threads the agent left behind must not keep the trial alive


def main(stdin: IO[bytes] | None = None) -> NoReturn:
    """Serve one trial over standard input and output, then exit."""
    enter_runner_process()
    writer = ProtocolWriter(open_protocol())
    try:
        request = read_request(stdin if stdin is not None else sys.stdin.buffer)
        trial = prepare_trial(request, writer)
    except RequestError as error:
        sys.stderr.write(f"agenttrust runner: {error}\n")
        _exit(EXIT_BAD_REQUEST)
    writer.send(ReadyMessage())
    writer.send(run_trial(request, trial))
    writer.close()
    _exit(0)
