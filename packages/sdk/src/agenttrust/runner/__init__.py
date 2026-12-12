"""The agent runner: the process the sandbox starts for each trial.

``python -m agenttrust.runner`` reads one ``RunnerRequest`` line on its standard input
and answers on its standard output, which it keeps for the protocol: ``ready``, then
one ``span`` per span as it ends, then ``result``. A model call is a ``model_request``
and a tool call is a ``tool_request``; the platform answers with ``model_reply`` or
``tool_reply`` on standard input. The host writes the security spans. Before anything
else the runner points file descriptor 1 at standard error, so whatever the agent
prints (or a subprocess writes) lands in ``agent.log`` and cannot break the protocol.

Who is to blame for a failure:

- before ``ready`` (a bad request or a tool mode the runner cannot serve) the runner
  exits with code 2 and the sandbox reports a platform error;
- after ``ready`` the agent's code is running: a missing entry point, an exception or an
  invalid return value is an agent error;
- a failure of the runner's own code after ``ready`` is still a platform error, and so is
  a model call the platform could not answer (unless the agent caught it). A spent model
  budget, a full trace and an invalid request are the agent's failure.
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import importlib
import importlib.util
import inspect
import os
import sys
import threading
import traceback
from collections.abc import Awaitable, Callable, Iterator
from pathlib import Path
from typing import IO, Any, Final, NoReturn, cast

from pydantic import ValidationError

from agenttrust._conversions import (
    InvalidAgentOutputError,
    agent_input,
    trial_output,
    trial_run,
)
from agenttrust.context import TrialRun, activate, enter_runner_process
from agenttrust.contract import JsonValue
from agenttrust.errors import ProtocolViolation, ToolArgumentsError
from agenttrust.model import ModelError
from agenttrust.runner.audit import install as install_audit
from agenttrust.tools import ToolRouter, UnsupportedToolModeError, run_tool_body
from agenttrust.tracing import MESSAGE_LIMIT_CHARS, Span, Tracer
from agenttrust_core.models.domain import ErrorInfo
from agenttrust_core.models.execution import (
    MAX_MESSAGE_BYTES,
    AgentOutcome,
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
    parse_host_reply,
)
from agenttrust_core.models.llm import ModelRequest, ModelResponse

__all__ = [
    "ADAPTERS",
    "EXIT_BAD_REQUEST",
    "MAX_RESULT_BYTES",
    "EntrypointError",
    "HostChannel",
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
ADAPTERS: Final = frozenset({"python", "langgraph"})
"""Agent adapters this runner serves. ``langgraph`` needs ``agenttrust[langgraph]``."""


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

    def send(
        self,
        message: (
            ReadyMessage
            | SpanMessage
            | ModelRequestMessage
            | ToolRequestMessage
            | ToolResultMessage
            | AuditMessage
            | ResultMessage
        ),
    ) -> None:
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


class _Waiter:
    __slots__ = ("done", "outcome")

    def __init__(self) -> None:
        self.done = threading.Event()
        self.outcome: ModelReplyMessage | ToolReplyMessage | ModelError = ModelError(
            "no answer yet", code="model.channel_closed", kind="ModelChannelClosed"
        )

    def settle(self, outcome: ModelReplyMessage | ToolReplyMessage | ModelError) -> None:
        self.outcome = outcome
        self.done.set()


def _model_outcome(reply: ModelReplyMessage) -> ModelResponse | ModelError:
    error = reply.error
    if error is None:  # a reply has exactly one of a response and an error
        return cast("ModelResponse", reply.response)
    return ModelError(error.message, code=error.code or "model.error", kind=error.type)


class HostChannel:
    """Carries the agent's model and tool calls to the platform and the replies back.

    A call is a ``model_request`` or a ``tool_request`` on the protocol, each carrying
    the span that was open when the agent made it. A reader thread takes each
    ``model_reply`` or ``tool_reply`` and wakes the call it answers, so concurrent
    calls do not mix. When the platform closes standard input or writes something that
    is not a reply, every call still waiting, and every later one, fails.
    """

    _CLOSED_CODE: Final = "model.channel_closed"

    def __init__(
        self, writer: ProtocolWriter, replies: IO[bytes], tracer: Tracer | None = None
    ) -> None:
        self._writer = writer
        self._replies = replies
        self._tracer = tracer
        self._lock = threading.Lock()
        self._pending: dict[str, _Waiter] = {}
        self._model_count = 0
        self._tool_count = 0
        self._closed: str | None = None
        self._reader: threading.Thread | None = None

    def __call__(self, request: ModelRequest) -> ModelResponse:
        """Send a ``model_request`` and return the model's response."""
        reply = self._exchange(
            ModelRequestMessage(id="pending", request=request, parent_span_id=self._parent())
        )
        if isinstance(reply, ModelError):
            raise reply
        if not isinstance(reply, ModelReplyMessage):
            raise self._channel_error("the platform answered a model request with a tool reply")
        outcome = _model_outcome(reply)
        if isinstance(outcome, ModelError):
            raise outcome
        return outcome

    def tool(
        self, name: str, args: dict[str, JsonValue], *, body: Callable[..., Any] | None = None
    ) -> ToolReplyMessage:
        """Send a ``tool_request`` and return the host's reply.

        An ``execute`` reply runs ``body`` in this process and reports the result. The
        host then answers ``answer`` or ``block``, which is what the agent sees.
        """
        reply = self._exchange(
            ToolRequestMessage(id="pending", tool=name, args=args, parent_span_id=self._parent())
        )
        if isinstance(reply, ModelError):
            raise reply
        if not isinstance(reply, ToolReplyMessage):
            raise self._channel_error("the platform answered a tool request with a model reply")
        if reply.action != "execute":
            return reply
        value, error = run_tool_body(body, name, args)
        final = self._exchange_result(ToolResultMessage(id=reply.id, value=value, error=error))
        if isinstance(final, ModelError):
            raise final
        if not isinstance(final, ToolReplyMessage):
            raise self._channel_error("the platform answered a tool result with a model reply")
        return final

    def _parent(self) -> str | None:
        if self._tracer is None:
            return None
        current = self._tracer.current()
        return None if current is None else current.span_id

    def _exchange(
        self, draft: ModelRequestMessage | ToolRequestMessage
    ) -> ModelReplyMessage | ToolReplyMessage | ModelError:
        waiter = _Waiter()
        with self._lock:
            if self._closed is not None:
                return self._channel_error(self._closed)
            if isinstance(draft, ModelRequestMessage):
                self._model_count += 1
                request_id = f"m{self._model_count}"
                message: ModelRequestMessage | ToolRequestMessage = draft.model_copy(
                    update={"id": request_id}
                )
            else:
                self._tool_count += 1
                request_id = f"t{self._tool_count}"
                message = draft.model_copy(update={"id": request_id})
            self._pending[request_id] = waiter
            if self._reader is None:
                self._reader = threading.Thread(target=self._read, daemon=True)
                self._reader.start()
        size = len(message.model_dump_json().encode("utf-8"))
        if size > MAX_MESSAGE_BYTES:
            self._forget(request_id)
            if isinstance(message, ModelRequestMessage):
                return ModelError(
                    (
                        f"the model request takes {size} bytes; the protocol limit is "
                        f"{MAX_MESSAGE_BYTES}"
                    ),
                    code="model.invalid_request",
                    kind="InvalidModelRequest",
                )
            raise ToolArgumentsError(
                message.tool,
                f"the tool request takes {size} bytes; the protocol limit is {MAX_MESSAGE_BYTES}",
            )
        self._writer.send(message)
        if self._writer.broken:
            self._forget(request_id)
            return self._channel_error("the platform stopped reading the protocol")
        waiter.done.wait()
        return waiter.outcome

    def _exchange_result(self, message: ToolResultMessage) -> ToolReplyMessage | ModelError:
        """Send a ``tool_result`` and wait for the host's final reply, on the same id."""
        waiter = _Waiter()
        with self._lock:
            if self._closed is not None:
                return self._channel_error(self._closed)
            self._pending[message.id] = waiter
        self._writer.send(message)
        if self._writer.broken:
            self._forget(message.id)
            return self._channel_error("the platform stopped reading the protocol")
        waiter.done.wait()
        outcome = waiter.outcome
        if isinstance(outcome, ToolReplyMessage):
            return outcome
        if isinstance(outcome, ModelError):
            return outcome
        return self._channel_error("the platform answered a tool result with a model reply")

    def _forget(self, request_id: str) -> None:
        with self._lock:
            self._pending.pop(request_id, None)

    def _channel_error(self, reason: str) -> ModelError:
        return ModelError(reason, code=self._CLOSED_CODE, kind="ModelChannelClosed")

    def _read(self) -> None:
        while True:
            line = self._replies.readline(MAX_MESSAGE_BYTES + 1)
            if not line:
                self._close("the platform closed the model channel")
                return
            if not line.strip():
                continue
            try:
                reply = parse_host_reply(line)
            except ValueError:
                self._close("the platform sent something that is not a model reply")
                return
            with self._lock:
                waiter = self._pending.pop(reply.id, None)
            if waiter is None:
                continue  # an answer to a call that already gave up
            waiter.settle(reply)

    def _close(self, reason: str) -> None:
        with self._lock:
            self._closed = reason
            waiting = list(self._pending.values())
            self._pending.clear()
        for waiter in waiting:
            waiter.settle(self._channel_error(reason))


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


def _require_adapter(adapter: str) -> None:
    """Refuse an adapter this process cannot run.

    ``http`` is a built-in name the runner does not serve. Any other name has to be
    an ``agenttrust.adapters`` plugin installed in this process. The published runner
    image does not include plugins that are installed only on the host, so a plugin
    adapter runs with the ``none`` profile or in an image that installs it.

    Raises:
        RequestError: the adapter is not available here.
    """
    if adapter in ADAPTERS:
        if adapter == "langgraph" and importlib.util.find_spec("langgraph") is None:
            raise RequestError(
                "agent adapter 'langgraph' needs agenttrust[langgraph], which is not installed"
            )
        return
    if adapter == "http":
        raise RequestError(f"agent adapter '{adapter}' is not available in this runner")
    from agenttrust_core.errors import PluginError
    from agenttrust_core.plugins import ADAPTERS_GROUP, load, select

    if not select(ADAPTERS_GROUP, adapter):
        raise RequestError(
            f"agent adapter '{adapter}' is not installed in this runner. "
            "The runner image does not include plugins installed on the host. "
            "Use the none profile, or an image that installs the adapter."
        )
    try:
        load(ADAPTERS_GROUP, adapter)
    except PluginError as error:
        raise RequestError(str(error)) from None


def prepare_trial(
    request: RunnerRequest, writer: ProtocolWriter, replies: IO[bytes] | None = None
) -> TrialRun:
    """The trial ``request`` asks for, with its tracer, tool router and model.

    ``replies`` is where the platform answers model and tool calls (standard input).
    With it, tools and models are served by the host and the runner writes neither
    security span. Without it, an in-process broker serves the mocks and a model call
    fails as not served.

    Raises:
        RequestError: the runner cannot serve it (adapter or tool mode).
    """
    _require_adapter(request.invocation.agent.adapter)
    tracer = Tracer(request.invocation.trial_id, writer.span)
    if replies is None:
        try:
            return trial_run(request, tracer=tracer)
        except UnsupportedToolModeError as error:
            raise RequestError(str(error)) from None
    channel = HostChannel(writer, replies, tracer)
    try:
        router = ToolRouter.remote(channel, request)
    except UnsupportedToolModeError as error:
        raise RequestError(str(error)) from None
    return trial_run(request, tracer=tracer, tools=router, model=channel, trace_model=False)


# --------------------------------------------------------------------------- running


def load_entrypoint(spec: str, adapter: str = "python") -> Callable[..., Any]:
    """The agent ``module.path:attribute`` names, as a callable ``run(inp, ctx)``.

    With the ``langgraph`` adapter the attribute is a graph, or a function that returns
    one, and the agent runs it. A plugin adapter receives that object and returns the
    callable the runner calls.

    Raises:
        EntrypointError: the module or attribute is missing, importing the module failed,
            or the attribute is not a callable (or not a graph).
    """
    if adapter == "http":
        raise EntrypointError(f"agent adapter '{adapter}' is not available in this runner")
    target = _load_attribute(spec)
    if adapter == "langgraph":
        from agenttrust.adapters.langgraph import NotAGraphError, as_agent

        try:
            return as_agent(target)
        except NotAGraphError as error:
            raise EntrypointError(f"'{spec}': {error}") from None
    if adapter not in ADAPTERS:
        return _plugin_agent(adapter, spec, target)
    if not callable(target):
        raise EntrypointError(f"'{spec}' is a {type(target).__name__}, not a callable")
    result: Callable[..., Any] = target
    return result


def _plugin_agent(adapter: str, spec: str, target: Any) -> Callable[..., Any]:
    """The callable a plugin adapter makes from the object's entry point."""
    from agenttrust_core.errors import PluginError
    from agenttrust_core.plugins import ADAPTERS_GROUP, load

    try:
        loaded = load(ADAPTERS_GROUP, adapter)
    except PluginError as error:
        raise EntrypointError(str(error)) from None
    plugin = loaded.object
    if isinstance(plugin, type):
        try:
            plugin = plugin()
        except Exception as error:
            raise EntrypointError(
                f"adapter '{adapter}' from {loaded.distribution} could not be constructed: "
                f"{type(error).__name__}: {error}"
            ) from None
    adapt = getattr(plugin, "adapt", None)
    try:
        if callable(adapt):
            produced = adapt(target)
        elif callable(plugin):
            produced = plugin(target)
        else:
            raise EntrypointError(f"adapter '{adapter}' from {loaded.distribution} is not callable")
    except EntrypointError:
        raise
    except Exception as error:
        raise EntrypointError(
            f"adapter '{adapter}' from {loaded.distribution} failed on '{spec}': "
            f"{type(error).__name__}: {error}"
        ) from None
    if not callable(produced):
        raise EntrypointError(
            f"adapter '{adapter}' from {loaded.distribution} returned "
            f"{type(produced).__name__}, not a callable"
        )
    agent: Callable[..., Any] = produced
    return agent


_PROTOCOL: contextvars.ContextVar[ProtocolWriter | None] = contextvars.ContextVar(
    "agenttrust_protocol", default=None
)


_AUDIT_EVENTS: Final = frozenset({"connect", "resolve", "open", "exec", "ctypes"})


def _send_audit(writer: ProtocolWriter, event: str, target: str) -> None:
    """Forward one audit event. A kind or target the hook does not use is dropped."""
    if event not in _AUDIT_EVENTS or not target:
        return
    writer.send(AuditMessage(event=event, target=target))  # type: ignore[arg-type]


def _install_audit(writer: ProtocolWriter) -> None:
    """Report escape-shaped calls on the protocol. Detection only."""
    install_audit(lambda event, target: _send_audit(writer, event, target))


def _load_attribute(spec: str) -> Any:
    module_name, _, attribute = spec.partition(":")
    writer = _PROTOCOL.get()
    if writer is not None:
        _install_audit(writer)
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
    return target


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


def _with_usage(result: ResultMessage, trial: TrialRun) -> ResultMessage:
    """``result`` with the tokens and cost of the trial's model calls."""
    if trial.model is None:
        return result
    totals = trial.model.totals
    return result.model_copy(
        update={
            "tokens": totals.tokens,
            "cost_usd": totals.cost_usd,
            "model_resolved_name": totals.model_resolved,
        }
    )


def _platform_model_error(error: BaseException) -> ErrorInfo | None:
    if isinstance(error, ModelError) and error.platform:
        message = error.message[:MESSAGE_LIMIT_CHARS]
        return ErrorInfo(type=error.kind, message=message, code=error.code)
    return None


def run_trial(request: RunnerRequest, trial: TrialRun) -> ResultMessage:
    """Run the agent once, inside the ``agent.run`` span, and say how it ended."""
    return _with_usage(_run(request, trial), trial)


def _run(request: RunnerRequest, trial: TrialRun) -> ResultMessage:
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
                entry = load_entrypoint(invocation.agent.entrypoint or "", invocation.agent.adapter)
                output = trial_output(_call_agent(entry, inp, trial.context))
            except BaseException as error:  # the agent's code failed, however it did
                if isinstance(error, ProtocolViolation):
                    failure = _agent_error("ProtocolError", error.message, "runner.protocol")
                    if span is not None:
                        span.fail(f"{failure.type}: {failure.message}")
                    return ResultMessage(outcome=AgentOutcome.AGENT_ERROR, error=failure)
                platform = _platform_model_error(error)
                failure = platform if platform is not None else _failure(error)
                if span is not None:
                    span.fail(f"{failure.type}: {failure.message}")
                outcome = AgentOutcome.INFRA_ERROR if platform else AgentOutcome.AGENT_ERROR
                return ResultMessage(outcome=outcome, error=failure)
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
    stream = stdin if stdin is not None else sys.stdin.buffer
    token = _PROTOCOL.set(writer)
    try:
        try:
            request = read_request(stream)
            trial = prepare_trial(request, writer, stream)
        except RequestError as error:
            sys.stderr.write(f"agenttrust runner: {error}\n")
            _exit(EXIT_BAD_REQUEST)
        writer.send(ReadyMessage())
        writer.send(run_trial(request, trial))
        writer.close()
    finally:
        _PROTOCOL.reset(token)
        install_audit(None)
    _exit(0)
