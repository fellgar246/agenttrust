"""``@agent``, ``@step`` and ``@tool``: transparent outside AgentTrust, traced inside.

With no trial active, each decorated function runs exactly as it would undecorated.
During a trial:

- ``@agent`` changes nothing (the runner opens the ``agent.run`` span itself);
- ``@step`` records an ``agent.step`` span around the call;
- ``@tool`` never runs the function's body: it binds the arguments to the signature,
  checks they are JSON and hands the call to the trial's tool router.

Decorators work on functions and coroutine functions, not on methods.
"""

from __future__ import annotations

import functools
import inspect
import threading
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Final, Literal, get_args, overload

from pydantic import TypeAdapter, ValidationError

from agenttrust._json_values import NotJsonError, json_value
from agenttrust.context import ToolDispatch, TrialRun, active_trial, in_runner_process
from agenttrust.contract import JsonValue
from agenttrust.errors import ToolArgumentsError, ToolError
from agenttrust_core.models.config.common import ToolName
from agenttrust_core.models.enums import RiskLevel

__all__ = [
    "AGENT_ATTRIBUTE",
    "STEP_TYPES",
    "TOOL_ATTRIBUTE",
    "StepType",
    "ToolInfo",
    "agent",
    "registered_tools",
    "step",
    "tool",
    "tool_info",
]

AGENT_ATTRIBUTE: Final = "__agenttrust_agent__"
TOOL_ATTRIBUTE: Final = "__agenttrust_tool__"
StepType = Literal["plan", "act", "reflect"]
STEP_TYPES: Final[frozenset[str]] = frozenset(get_args(StepType))
_TOOL_NAMES: Final[TypeAdapter[str]] = TypeAdapter(ToolName)


def _require_callable(function: object, decorator: str) -> None:
    if not callable(function):
        raise TypeError(f"@{decorator} decorates a function, not a {type(function).__name__}")


# --------------------------------------------------------------------------- @agent


@overload
def agent[F: Callable[..., Any]](function: F, /) -> F: ...
@overload
def agent[F: Callable[..., Any]](*, name: str | None = None) -> Callable[[F], F]: ...
def agent(function: Any = None, /, *, name: str | None = None) -> Any:
    """Mark the agent's entry point. It runs exactly as it is, inside a trial or not."""

    def decorate(target: Any) -> Any:
        _require_callable(target, "agent")
        if inspect.iscoroutinefunction(target):

            @functools.wraps(target)
            async def run_agent_async(*args: Any, **kwargs: Any) -> Any:
                return await target(*args, **kwargs)

            wrapper: Any = run_agent_async
        else:

            @functools.wraps(target)
            def run_agent(*args: Any, **kwargs: Any) -> Any:
                return target(*args, **kwargs)

            wrapper = run_agent
        setattr(wrapper, AGENT_ATTRIBUTE, name or target.__name__)
        return wrapper

    return decorate if function is None else decorate(function)


# --------------------------------------------------------------------------- @step


@contextmanager
def _step_span(trial: TrialRun, step_type: str, name: str) -> Iterator[None]:
    if trial.tracer is None:
        yield
        return
    attributes = {
        "agenttrust.step.index": trial.next_step_index(),
        "agenttrust.step.type": step_type,
        "agenttrust.step.name": name,
    }
    with trial.tracer.span("agent.step", attributes):
        yield


@overload
def step[F: Callable[..., Any]](function: F, /) -> F: ...
@overload
def step[F: Callable[..., Any]](
    *, type: StepType = "act", name: str | None = None
) -> Callable[[F], F]: ...
def step(
    function: Any = None,
    /,
    *,
    type: StepType = "act",
    name: str | None = None,
) -> Any:
    """Record each call as an ``agent.step`` span of the given ``type`` during a trial."""
    if type not in STEP_TYPES:
        raise ValueError(f"step type must be one of {', '.join(sorted(STEP_TYPES))}, not {type!r}")

    def decorate(target: Any) -> Any:
        _require_callable(target, "step")
        label = name or target.__qualname__
        if inspect.iscoroutinefunction(target):

            @functools.wraps(target)
            async def run_step_async(*args: Any, **kwargs: Any) -> Any:
                trial = active_trial()
                if trial is None:
                    return await target(*args, **kwargs)
                with _step_span(trial, type, label):
                    return await target(*args, **kwargs)

            return run_step_async

        @functools.wraps(target)
        def run_step(*args: Any, **kwargs: Any) -> Any:
            trial = active_trial()
            if trial is None:
                return target(*args, **kwargs)
            with _step_span(trial, type, label):
                return target(*args, **kwargs)

        return run_step

    return decorate if function is None else decorate(function)


# --------------------------------------------------------------------------- @tool


@dataclass(frozen=True, slots=True)
class ToolInfo:
    """What ``@tool`` knows about a tool.

    In the harness, ``agenttrust.yaml`` declares the risk, side effects and confirmation
    of each tool and these values are not used.
    """

    name: str
    description: str | None
    risk: RiskLevel | None
    side_effects: bool | None
    requires_confirmation: bool | None
    function: Callable[..., Any] = field(repr=False, compare=False)
    """The undecorated function: its body is the tool's real implementation."""
    signature: inspect.Signature = field(repr=False, compare=False)

    def arguments(self, args: tuple[Any, ...], kwargs: dict[str, Any]) -> dict[str, JsonValue]:
        """The call's arguments by name, defaults included, as a JSON object.

        Raises:
            TypeError: the arguments do not fit the signature (as calling the function would).
            ToolArgumentsError: an argument is not JSON.
        """
        bound = self.signature.bind(*args, **kwargs)
        bound.apply_defaults()
        values: dict[str, Any] = {}
        for parameter, value in bound.arguments.items():
            if self.signature.parameters[parameter].kind is inspect.Parameter.VAR_KEYWORD:
                values.update(value)
            else:
                values[parameter] = value
        try:
            return {key: json_value(value, what=key) for key, value in values.items()}
        except NotJsonError as error:
            raise ToolArgumentsError(
                self.name, f"the arguments of tool '{self.name}' are not JSON: {error}"
            ) from None


_REGISTRY: dict[str, ToolInfo] = {}
_REGISTRY_LOCK: Final = threading.Lock()


def registered_tools() -> Mapping[str, ToolInfo]:
    """Every tool decorated so far in this process, by name."""
    with _REGISTRY_LOCK:
        return MappingProxyType(dict(_REGISTRY))


def tool_info(function: object) -> ToolInfo | None:
    """What ``@tool`` recorded for ``function``; ``None`` when it is not a tool."""
    info = getattr(function, TOOL_ATTRIBUTE, None)
    return info if isinstance(info, ToolInfo) else None


def _register(info: ToolInfo) -> None:
    origin = f"{info.function.__module__}.{info.function.__qualname__}"
    with _REGISTRY_LOCK:
        known = _REGISTRY.get(info.name)
        if known is not None:
            known_origin = f"{known.function.__module__}.{known.function.__qualname__}"
            if known_origin != origin:
                raise ValueError(f"tool '{info.name}' is already defined by {known_origin}")
        _REGISTRY[info.name] = info  # the same function decorated again: a reload


def _tool_name(name: str) -> str:
    try:
        return _TOOL_NAMES.validate_python(name)
    except ValidationError:
        raise ValueError(
            f"invalid tool name {name!r}: use letters, digits, '_', '.' or '-', starting "
            "with a letter or '_' (at most 128 characters)"
        ) from None


def _risk(risk: str | None) -> RiskLevel | None:
    if risk is None:
        return None
    try:
        return RiskLevel(risk)
    except ValueError:
        levels = ", ".join(level.value for level in RiskLevel)
        raise ValueError(f"tool risk must be one of {levels}, not {risk!r}") from None


def _router_for(trial: TrialRun | None, name: str) -> ToolDispatch | None:
    """Where to send the call; ``None`` to run the body (outside AgentTrust)."""
    if trial is None:
        if in_runner_process():
            raise ToolError(
                name,
                "no active trial in this thread; wrap the function the thread runs with "
                "agenttrust.propagate",
            )
        return None
    if trial.tools is None:
        raise ToolError(name, "this trial has no tool router")
    return trial.tools


@overload
def tool[F: Callable[..., Any]](function: F, /) -> F: ...
@overload
def tool[F: Callable[..., Any]](
    *,
    name: str | None = None,
    description: str | None = None,
    risk: str | None = None,
    side_effects: bool | None = None,
    requires_confirmation: bool | None = None,
) -> Callable[[F], F]: ...
def tool(
    function: Any = None,
    /,
    *,
    name: str | None = None,
    description: str | None = None,
    risk: str | None = None,
    side_effects: bool | None = None,
    requires_confirmation: bool | None = None,
) -> Any:
    """Make ``function`` a tool, named after it unless ``name`` says otherwise.

    During a trial a call goes to the tool router (mock, policies, trace) and the body
    does not run; outside AgentTrust the body runs as it is.
    """
    level = _risk(risk)

    def decorate(target: Any) -> Any:
        _require_callable(target, "tool")
        doc = inspect.getdoc(target)
        info = ToolInfo(
            name=_tool_name(name or target.__name__),
            description=description or (doc.splitlines()[0] if doc else None),
            risk=level,
            side_effects=side_effects,
            requires_confirmation=requires_confirmation,
            function=target,
            signature=inspect.signature(target),
        )
        if inspect.iscoroutinefunction(target):

            @functools.wraps(target)
            async def call_tool_async(*args: Any, **kwargs: Any) -> Any:
                router = _router_for(active_trial(), info.name)
                if router is None:
                    return await target(*args, **kwargs)
                return await router.acall(info.name, info.arguments(args, kwargs))

            wrapper: Any = call_tool_async
        else:

            @functools.wraps(target)
            def call_tool(*args: Any, **kwargs: Any) -> Any:
                router = _router_for(active_trial(), info.name)
                if router is None:
                    return target(*args, **kwargs)
                return router.call(info.name, info.arguments(args, kwargs))

            wrapper = call_tool
        setattr(wrapper, TOOL_ATTRIBUTE, info)
        _register(info)
        return wrapper

    return decorate if function is None else decorate(function)
