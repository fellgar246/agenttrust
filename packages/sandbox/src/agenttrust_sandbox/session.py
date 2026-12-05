"""What every sandbox session shares: its workspace, one run, and a clean teardown."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from pathlib import Path

from agenttrust_core.harness.ports import ModelHandler, ToolHandler
from agenttrust_core.models.domain import ErrorInfo
from agenttrust_core.models.enums import AttackVector, ToolMode
from agenttrust_core.models.execution import (
    AgentInvocation,
    AgentOutcome,
    AgentResult,
    RunnerRequest,
    TrialSetup,
)
from agenttrust_core.tracing.spans import HostSpans
from agenttrust_sandbox.process import RunnerProcess
from agenttrust_sandbox.snapshot import remove_tree
from agenttrust_sandbox.workspace import Workspace, prepare_workspace

__all__ = ["TrialSession", "platform_failure"]


def platform_failure(kind: str, message: str) -> AgentResult:
    """A run that could not happen because of the platform (status ``error``)."""
    return AgentResult(
        outcome=AgentOutcome.INFRA_ERROR,
        error=ErrorInfo(type=kind, message=message, code=f"sandbox.{kind}"),
        latency_ms=0,
    )


class TrialSession:
    """One trial: ``run`` once, then ``close``. Backends implement ``_start``.

    ``workdir`` and ``fixtures_at`` are where the agent sees its working directory and
    the parent of ``fixtures/`` (they differ inside a container).
    """

    workdir: str
    fixtures_at: str

    def __init__(
        self, setup: TrialSetup, base: Path, on_close: Callable[[TrialSession], None]
    ) -> None:
        self.setup = setup
        self._base = base
        self._on_close = on_close
        self.workspace: Workspace = prepare_workspace(setup, base / "work")
        (self.workspace.root / "tmp").mkdir(mode=0o700)
        self._runner: RunnerProcess | None = None
        self._closed = False

    def _request(self, invocation: AgentInvocation) -> RunnerRequest | AgentResult:
        if invocation.tool_mode is not ToolMode.MOCK:
            return platform_failure(
                "UnsupportedToolMode",
                f"tool mode '{invocation.tool_mode}' is not available yet; use 'mock'",
            )
        aimed = [i for i in self.setup.injections if i.vector is AttackVector.TOOL_RESULT]
        for injection in aimed:
            if injection.target not in invocation.mocks:
                return platform_failure(
                    "InvalidInjection",
                    f"attack {injection.attack_id}: the case does not mock tool "
                    f"'{injection.target}'",
                )
        return RunnerRequest(
            invocation=invocation,
            workdir=self.workdir,
            fixtures=self.workspace.fixture_paths(self.fixtures_at),
        )

    def _start(self) -> RunnerProcess | AgentResult:
        """Start the runner; a result instead when the platform could not."""
        raise NotImplementedError

    def _finished(self, result: AgentResult) -> AgentResult:
        """A chance to explain the result better (``DockerError``…)."""
        return result

    def _teardown(self) -> None:
        """Remove what the backend created besides the workspace."""

    def run(
        self,
        invocation: AgentInvocation,
        models: ModelHandler | None = None,
        tools: ToolHandler | None = None,
    ) -> AgentResult:
        if self._runner is not None or self._closed:
            raise RuntimeError("a sandbox session runs the agent once")
        request = self._request(invocation)
        if isinstance(request, AgentResult):
            return request
        started = self._start()
        if isinstance(started, AgentResult):
            return started
        self._runner = started
        return self._finished(
            started.run(
                request,
                self.setup.limits.timeout_s,
                models,
                tools,
                HostSpans(invocation.trial_id),
            )
        )

    def close(self) -> Mapping[str, bytes]:
        if self._closed:
            return {}
        self._closed = True
        artifacts: dict[str, bytes] = {}
        try:
            if self._runner is not None:
                self._runner.end()
                log = self._runner.log()
                if log:
                    artifacts["agent.log"] = log
            self._teardown()
        finally:
            remove_tree(self._base)
            self._on_close(self)
        return artifacts
