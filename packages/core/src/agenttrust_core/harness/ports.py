"""What the harness needs from the modules it orchestrates.

The harness owns these interfaces; the sandbox, evaluator, policy and attack packages
implement them. The core never imports those packages: the command line wires the
implementations in.

All interfaces are synchronous; the orchestrator calls them from worker threads.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from pydantic import Field

from agenttrust_core.config.project import LoadedProject
from agenttrust_core.harness.planning import PlannedTrial
from agenttrust_core.models.base import ATModel
from agenttrust_core.models.domain import (
    EvidenceKind,
    Finding,
    MetricValue,
    Score,
    TestCase,
    TrialOutput,
    TrialRecord,
    Violation,
)
from agenttrust_core.models.enums import SandboxProfile
from agenttrust_core.models.execution import (
    AgentInvocation,
    AgentResult,
    ToolReplyMessage,
    ToolRequestMessage,
    TrialSetup,
)
from agenttrust_core.models.llm import ModelRequest, ModelResponse
from agenttrust_core.models.trajectory import Trajectory
from agenttrust_core.redaction import Redactor
from agenttrust_core.tracing.spans import HostSpans

__all__ = [
    "BaseTrialHook",
    "EvalContext",
    "EvalOutcome",
    "FailedExpectation",
    "HookOutcome",
    "ModelGateway",
    "ModelHandler",
    "PolicyChecker",
    "SandboxBackend",
    "SandboxSession",
    "ToolHandler",
    "TraceRedactor",
    "TrialEvaluator",
    "TrialHook",
    "TrialRef",
]


# --------------------------------------------------------------------------- models

type ModelHandler = Callable[[ModelRequest], ModelResponse]
"""Answers the model calls of one trial; an exception becomes an error for the agent.

The sandbox calls it from a worker thread.
"""


@runtime_checkable
class ToolHandler(Protocol):
    """Serves the agent's tool calls from outside the sandbox."""

    def request(self, message: ToolRequestMessage, spans: HostSpans) -> ToolReplyMessage:
        """The reply to one tool call, after its security spans are written on ``spans``."""
        ...


@dataclass(frozen=True, slots=True)
class TrialRef:
    """What the model gateway needs to know about the trial a call comes from."""

    run_id: str
    trial_id: str
    suite: str
    case_id: str
    attempt: int
    variant: str = ""
    """Empty for a clean trial, ``<campaign>/<attack>`` for an attacked one."""


@runtime_checkable
class ModelGateway(Protocol):
    """Answers the agent's model calls from outside the sandbox."""

    def complete(self, trial: TrialRef, request: ModelRequest) -> ModelResponse:
        """The model's answer; raise an ``AgentTrustError`` the agent should see."""
        ...

    def reset(self, trial: TrialRef) -> None:
        """Drop this trial's recorded calls and replay counts before it is tried again."""
        ...


# --------------------------------------------------------------------------- sandbox


@runtime_checkable
class SandboxSession(Protocol):
    """One isolated environment, used for exactly one trial."""

    def run(
        self,
        invocation: AgentInvocation,
        models: ModelHandler | None = None,
        tools: ToolHandler | None = None,
    ) -> AgentResult:
        """Run the agent once, enforcing ``limits.timeout_s``.

        ``models`` answers the agent's model calls; without it they fail as unavailable.
        ``tools`` serves tool calls; without it every call is blocked. Agent failures
        and timeouts are reported in the result, never raised; raise
        ``SandboxUnavailableError`` only when the platform itself fails.
        """
        ...

    def close(self) -> Mapping[str, bytes]:
        """Tear the environment down and return its artifacts (name → content).

        Idempotent, and must succeed even after a failed or timed-out ``run``.
        """
        ...


@runtime_checkable
class SandboxBackend(Protocol):
    """Creates sandbox sessions (local process, container…)."""

    @property
    def name(self) -> str: ...

    def check(self, profile: SandboxProfile, *, ci: bool, unsafe_local: bool) -> None:
        """Raise ``UnsafeProfileError`` if ``profile`` may not run here.

        The ``none`` profile has no isolation: it needs ``unsafe_local`` and is refused
        in CI. Raise ``SandboxUnavailableError`` if the backend cannot work at all.
        """
        ...

    def open(self, setup: TrialSetup) -> SandboxSession:
        """Prepare a fresh environment; ``SandboxUnavailableError`` if it cannot."""
        ...


# --------------------------------------------------------------------------- evaluation


@dataclass(frozen=True, slots=True)
class EvalContext:
    """What evaluators, policy checkers and hooks may need besides the trajectory."""

    run_id: str
    trial_id: str
    seed: int
    project: LoadedProject
    redactor: Redactor
    trial: TrialRef | None = None
    """The trial's place in the run, which a judge's cassette is keyed by."""


class FailedExpectation(ATModel):
    """An expectation of the case that did not hold."""

    index: int = Field(ge=0)
    """Position in ``TestCase.expectations``."""
    type: str
    reason: str
    """Why it failed, without agent output (it is shown in CI logs and JUnit)."""
    kind: EvidenceKind | None = None
    """What the expectation rests on. Empty when the evaluator did not say."""


class EvalOutcome(ATModel):
    scores: tuple[Score, ...] = ()
    findings: tuple[Finding, ...] = ()
    failed_expectations: tuple[FailedExpectation, ...] = ()

    @property
    def passed(self) -> bool:
        return not self.failed_expectations


class HookOutcome(ATModel):
    scores: tuple[Score, ...] = ()
    findings: tuple[Finding, ...] = ()


@runtime_checkable
class TrialEvaluator(Protocol):
    """Checks the expectations of a case against what the agent did."""

    def evaluate(
        self, case: TestCase, trajectory: Trajectory, result: AgentResult, ctx: EvalContext
    ) -> EvalOutcome: ...


@runtime_checkable
class PolicyChecker(Protocol):
    """Policy violations of a trial: offline checks plus runtime guard decisions."""

    def check(
        self,
        trajectory: Trajectory,
        case: TestCase,
        ctx: EvalContext,
        output: TrialOutput | None = None,
    ) -> tuple[Violation, ...]:
        """``output`` is the answer the evaluators saw (``None`` when there was none)."""
        ...


@runtime_checkable
class TrialHook(Protocol):
    """Extension points around each trial and the run (attacks, canaries…)."""

    @property
    def id(self) -> str: ...

    def before_trial(self, trial: PlannedTrial, setup: TrialSetup) -> TrialSetup:
        """Adjust the setup, for example to add injections or canaries."""
        ...

    def after_trial(
        self, trial: PlannedTrial, trajectory: Trajectory, result: AgentResult, ctx: EvalContext
    ) -> HookOutcome:
        """Extra scores and findings, for example attack success detectors."""
        ...

    def metrics(
        self, records: Sequence[TrialRecord], *, seed: int | None = None
    ) -> Mapping[str, MetricValue]:
        """Run metrics this hook contributes, such as the attack success rate.

        ``seed`` is the run seed. A hook uses it for an interval that resamples cases.
        """
        ...


class BaseTrialHook:
    """A hook that does nothing; subclass it and override what you need."""

    id = "base"

    def before_trial(self, trial: PlannedTrial, setup: TrialSetup) -> TrialSetup:
        return setup

    def after_trial(
        self, trial: PlannedTrial, trajectory: Trajectory, result: AgentResult, ctx: EvalContext
    ) -> HookOutcome:
        return HookOutcome()

    def metrics(
        self, records: Sequence[TrialRecord], *, seed: int | None = None
    ) -> Mapping[str, MetricValue]:
        del seed
        return {}


@runtime_checkable
class TraceRedactor(Protocol):
    """Removes secrets from text before it is stored.

    ``Redactor`` fits, and so does ``LayeredRedactor``: its ``redact`` and
    ``redact_bytes`` use the defaults (no entropy), and the harness passes it where a
    ``TraceRedactor`` is expected. Entropy runs only when a caller opts in with
    ``payload=True``.
    """

    def redact(self, text: str) -> str: ...

    def redact_bytes(self, data: bytes) -> bytes: ...
