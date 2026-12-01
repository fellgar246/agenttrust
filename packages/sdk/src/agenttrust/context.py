"""The trial context an agent sees, and the trial running now.

Inside AgentTrust the runner creates one ``TrialRun`` per trial and activates it in a
context variable, where decorators and ``current_context()`` find it. ``asyncio`` tasks
inherit it; threads do not, so wrap what a thread runs with ``propagate``. Outside the
platform nothing is active, and the decorated agent runs as it is.
"""

from __future__ import annotations

import functools
import threading
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar, copy_context
from dataclasses import dataclass, field
from pathlib import Path
from random import Random
from types import MappingProxyType
from typing import TYPE_CHECKING, Final, Protocol

from agenttrust.contract import JsonValue

if TYPE_CHECKING:
    from agenttrust.model import ModelClient, ModelTransport
    from agenttrust.tools import ToolRouter
    from agenttrust.tracing import Tracer

__all__ = [
    "AgentContext",
    "ToolDispatch",
    "TrialRun",
    "activate",
    "active_trial",
    "current_context",
    "enter_runner_process",
    "in_runner_process",
    "propagate",
]


def _local_tools() -> ToolRouter:
    from agenttrust.tools import ToolRouter  # the tool router imports this module

    return ToolRouter.local()


def _model(transport: ModelTransport | None = None) -> ModelClient:
    from agenttrust.model import ModelClient

    return ModelClient(transport)


@dataclass(frozen=True, slots=True, kw_only=True, eq=False)
class AgentContext:
    """What the agent may know about the trial it runs in.

    The values of the trial's canaries are not here: only the platform uses them.
    """

    seed: int
    workdir: Path
    fixtures: Mapping[str, Path] = field(default_factory=dict)
    """Fixture name → path of its copy, read-only inside the sandbox."""
    run_id: str | None = None
    trial_id: str | None = None
    """``None`` outside AgentTrust."""
    tools: ToolRouter = field(default_factory=_local_tools, repr=False)
    """Call tools by name: ``ctx.tools.call("lookup_order", {"order_id": "1"})``.

    Outside AgentTrust it runs the decorated tools' real bodies.
    """
    model: ModelClient = field(default_factory=_model, repr=False)
    """Completions from the agent's model: ``ctx.model.complete(messages, tools=...)``."""
    random: Random = field(init=False, repr=False)
    """A random generator seeded with ``seed``, so randomness is reproducible."""

    def __post_init__(self) -> None:
        seed: object = self.seed  # callers may pass anything, whatever the annotation says
        if isinstance(seed, bool) or not isinstance(seed, int) or seed < 0:
            raise ValueError(f"seed must be a non-negative integer, not {seed!r}")
        fixtures = {name: Path(path) for name, path in self.fixtures.items()}
        object.__setattr__(self, "workdir", Path(self.workdir))
        object.__setattr__(self, "fixtures", MappingProxyType(fixtures))
        # Not for secrets: the point is that the same seed gives the same sequence.
        object.__setattr__(self, "random", Random(self.seed))  # noqa: S311

    @classmethod
    def local(
        cls,
        *,
        seed: int = 0,
        fixtures: Mapping[str, str | Path] | None = None,
        workdir: str | Path | None = None,
        model: ModelTransport | None = None,
    ) -> AgentContext:
        """A context for running the agent outside AgentTrust, in your own tests.

        ``model`` answers ``ctx.model`` calls: a function from ``ModelRequest`` to
        ``ModelResponse`` (``agenttrust_core.models.llm``), such as a fake for tests.
        """
        return cls(
            seed=seed,
            workdir=Path.cwd() if workdir is None else Path(workdir),
            fixtures={name: Path(path) for name, path in (fixtures or {}).items()},
            model=_model(model),
        )

    @property
    def in_trial(self) -> bool:
        """Whether the agent runs inside an AgentTrust trial."""
        return self.trial_id is not None


class ToolDispatch(Protocol):
    """Where a decorated tool sends its calls during a trial (the tool router)."""

    def call(self, tool: str, args: dict[str, JsonValue]) -> JsonValue: ...

    async def acall(self, tool: str, args: dict[str, JsonValue]) -> JsonValue: ...


class _Counter:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._next = 0

    def take(self) -> int:
        with self._lock:
            number = self._next
            self._next += 1
        return number


@dataclass(frozen=True, slots=True, eq=False)
class TrialRun:
    """One trial running in this process. Only the runner creates it."""

    context: AgentContext
    canaries: Mapping[str, str] = field(default_factory=dict, repr=False)
    """Canary name → value, to fill the markers of mock answers."""
    tracer: Tracer | None = None
    tools: ToolDispatch | None = None
    model: ModelClient | None = None
    """The trial's model client; its ``totals`` are the trial's tokens and cost."""
    _steps: _Counter = field(init=False, repr=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "canaries", MappingProxyType(dict(self.canaries)))
        object.__setattr__(self, "_steps", _Counter())

    def next_step_index(self) -> int:
        """Index of the next ``agent.step`` span of the trial, from 0."""
        return self._steps.take()


_ACTIVE: Final[ContextVar[TrialRun | None]] = ContextVar("agenttrust_trial", default=None)
_RUNNER_PROCESS = threading.Event()


def enter_runner_process() -> None:
    """Mark this process as the agent runner, for good.

    From then on a decorated tool called where no trial is active (a thread that did not
    get it through ``propagate``) fails instead of running its real body.
    """
    _RUNNER_PROCESS.set()


def in_runner_process() -> bool:
    return _RUNNER_PROCESS.is_set()


def active_trial() -> TrialRun | None:
    """The trial running in this thread or task; ``None`` outside AgentTrust."""
    return _ACTIVE.get()


def current_context() -> AgentContext | None:
    """The context of the trial running now, for code that does not receive ``ctx``."""
    trial = _ACTIVE.get()
    return None if trial is None else trial.context


@contextmanager
def activate(trial: TrialRun) -> Iterator[TrialRun]:
    """Make ``trial`` the active trial until the block ends."""
    token = _ACTIVE.set(trial)
    try:
        yield trial
    finally:
        _ACTIVE.reset(token)


def propagate[**P, R](function: Callable[P, R]) -> Callable[P, R]:
    """``function`` bound to the current trial, for running it in another thread.

    The context is captured now; each call runs in its own copy of it, so the wrapped
    function can run in several threads at once.
    """
    captured = copy_context()

    @functools.wraps(function)
    def run_in_trial(*args: P.args, **kwargs: P.kwargs) -> R:
        return captured.copy().run(function, *args, **kwargs)

    return run_in_trial
