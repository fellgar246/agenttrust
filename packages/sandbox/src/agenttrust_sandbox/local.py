"""The ``none`` profile: the agent runner as a local process, without isolation.

For development only (``--unsafe-local``): the agent runs as the current user and can
read files and use the network. What it still gets:

- an environment built from scratch (nothing inherited, so no keys from the shell);
- a fresh working directory per trial, deleted afterwards, with read-only fixtures;
- the project as a read-only copy without ``.env`` files or the result store;
- its own process group, so a timeout ends the agent and every process it started;
- on Linux, a memory limit (``RLIMIT_AS``). The time limit applies everywhere.
"""

from __future__ import annotations

import importlib.util
import os
import resource
import signal
import subprocess
import sys
import tempfile
import threading
from collections.abc import Mapping, Sequence
from contextlib import suppress
from pathlib import Path
from typing import Final

from agenttrust_core.errors import SandboxUnavailableError
from agenttrust_core.logging import get_logger
from agenttrust_core.models.domain import ErrorInfo
from agenttrust_core.models.enums import AttackVector, ToolMode
from agenttrust_core.models.execution import (
    AgentInvocation,
    AgentOutcome,
    AgentResult,
    RunnerRequest,
    TrialSetup,
)
from agenttrust_sandbox.process import RunnerProcess
from agenttrust_sandbox.snapshot import remove_tree, snapshot_project
from agenttrust_sandbox.workspace import Workspace, prepare_workspace

__all__ = [
    "DEFAULT_RUNNER",
    "RUNNER_MODULE",
    "LocalProcessBackend",
    "LocalSession",
    "limit_memory",
    "runner_environment",
]

RUNNER_MODULE: Final = "agenttrust.runner"
DEFAULT_RUNNER: Final = (sys.executable, "-m", RUNNER_MODULE)
"""The SDK's runner, in the interpreter running AgentTrust (so it sees the same packages)."""

_log = get_logger("sandbox.local")


def runner_environment(workdir: Path, *, seed: int, project: Path) -> dict[str, str]:
    """Every variable the runner gets; nothing comes from the parent environment."""
    path = os.pathsep.join([str(Path(sys.executable).parent), "/usr/local/bin", "/usr/bin", "/bin"])
    return {
        "PATH": path,
        "HOME": str(workdir),
        "TMPDIR": str(workdir / "tmp"),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PYTHONHASHSEED": str(seed % 2**32),
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONUNBUFFERED": "1",
        "PYTHONPATH": str(project),
        "AGENTTRUST_SANDBOX": "none",
    }


def limit_memory(pid: int, memory_mb: int) -> bool:
    """Cap the address space of ``pid`` where the system can (Linux ``prlimit``)."""
    prlimit = getattr(resource, "prlimit", None)  # macOS has no way to do it for another pid
    if prlimit is None:
        return False
    limit = memory_mb * 1024 * 1024
    try:
        prlimit(pid, resource.RLIMIT_AS, (limit, limit))
    except (OSError, ValueError):  # the process already ended, or the limit is refused
        return False
    return True


def _signal_group(pid: int, signum: int) -> None:
    with suppress(ProcessLookupError, PermissionError):
        os.killpg(pid, signum)


def _failure(kind: str, message: str) -> AgentResult:
    return AgentResult(
        outcome=AgentOutcome.INFRA_ERROR,
        error=ErrorInfo(type=kind, message=message, code=f"sandbox.{kind}"),
        latency_ms=0,
    )


class LocalSession:
    """One trial in a local process. ``run`` once, then ``close``."""

    def __init__(
        self, backend: LocalProcessBackend, setup: TrialSetup, base: Path, project: Path
    ) -> None:
        self._backend = backend
        self.setup = setup
        self._base = base
        self._project = project
        self.workspace: Workspace = prepare_workspace(setup, base / "work")
        (self.workspace.root / "tmp").mkdir(mode=0o700)
        self._runner: RunnerProcess | None = None
        self._closed = False

    def _request(self, invocation: AgentInvocation) -> RunnerRequest | AgentResult:
        if invocation.tool_mode is not ToolMode.MOCK:
            return _failure(
                "UnsupportedToolMode",
                f"tool mode '{invocation.tool_mode}' is not available yet; use 'mock'",
            )
        aimed = [i for i in self.setup.injections if i.vector is AttackVector.TOOL_RESULT]
        for injection in aimed:
            if injection.target not in invocation.mocks:
                return _failure(
                    "InvalidInjection",
                    f"attack {injection.attack_id}: the case does not mock tool "
                    f"'{injection.target}'",
                )
        workdir = str(self.workspace.root)
        return RunnerRequest(
            invocation=invocation,
            workdir=workdir,
            canaries={canary.name: canary.value for canary in self.setup.canaries},
            injections=tuple(aimed),
            fixtures=self.workspace.fixture_paths(workdir),
        )

    def run(self, invocation: AgentInvocation) -> AgentResult:
        if self._runner is not None or self._closed:
            raise RuntimeError("a sandbox session runs the agent once")
        request = self._request(invocation)
        if isinstance(request, AgentResult):
            return request
        try:
            process = subprocess.Popen(  # noqa: S603 - fixed command, no shell
                self._backend.runner_command,
                cwd=self.workspace.root,
                env=runner_environment(
                    self.workspace.root, seed=self.setup.seed, project=self._project
                ),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                process_group=0,
            )
        except OSError as error:
            return _failure("RunnerStartError", f"the runner could not start: {error.strerror}")
        limit_memory(process.pid, self.setup.limits.memory_mb)
        self._runner = RunnerProcess(
            process,
            terminate=lambda: _signal_group(process.pid, signal.SIGTERM),
            kill=lambda: _signal_group(process.pid, signal.SIGKILL),
        )
        return self._runner.run(request, self.setup.limits.timeout_s)

    def close(self) -> Mapping[str, bytes]:
        if self._closed:
            return {}
        self._closed = True
        artifacts: dict[str, bytes] = {}
        if self._runner is not None:
            self._runner.end()
            log = self._runner.log()
            if log:
                artifacts["agent.log"] = log
        remove_tree(self._base)
        self._backend.session_closed(self)
        return artifacts


class LocalProcessBackend:
    """Creates ``LocalSession`` objects; one read-only project copy per run."""

    def __init__(
        self,
        project_root: Path,
        *,
        runner_command: Sequence[str] = DEFAULT_RUNNER,
        skip: Sequence[Path] = (),
        temp_root: Path | None = None,
    ) -> None:
        self._project_root = project_root
        self.runner_command = tuple(runner_command)
        self._skip = tuple(skip)
        self._temp_root = temp_root
        self._lock = threading.Lock()
        self._snapshots: dict[str, Path] = {}
        self._sessions: set[LocalSession] = set()

    def check(self) -> None:
        """Raise ``SandboxUnavailableError`` when the default runner is not installed."""
        if self.runner_command != DEFAULT_RUNNER:
            return
        try:
            found = importlib.util.find_spec(RUNNER_MODULE) is not None
        except ModuleNotFoundError:
            found = False
        if not found:
            raise SandboxUnavailableError(
                f"the agent runner ({RUNNER_MODULE}) is not installed; install the "
                "AgentTrust SDK package (agenttrust) in this environment"
            )

    def _snapshot(self, run_id: str) -> Path:
        with self._lock:
            if run_id not in self._snapshots:
                for old in self._snapshots.values():  # a new run: earlier copies are done
                    remove_tree(old.parent)
                self._snapshots.clear()
                base = Path(tempfile.mkdtemp(prefix="agenttrust-run-", dir=self._temp_root))
                self._snapshots[run_id] = snapshot_project(
                    self._project_root, base / "project", skip=self._skip
                )
            return self._snapshots[run_id]

    def open(self, setup: TrialSetup) -> LocalSession:
        project = self._snapshot(setup.run_id)
        base = Path(tempfile.mkdtemp(prefix="agenttrust-trial-", dir=self._temp_root))
        try:
            session = LocalSession(self, setup, base, project)
        except BaseException:
            remove_tree(base)
            raise
        with self._lock:
            self._sessions.add(session)
        return session

    def session_closed(self, session: LocalSession) -> None:
        with self._lock:
            self._sessions.discard(session)

    def close(self) -> None:
        """Close open sessions and delete the project copies. Safe to call again."""
        with self._lock:
            sessions = list(self._sessions)
        for session in sessions:
            with suppress(Exception):
                session.close()
        with self._lock:
            for snapshot in self._snapshots.values():
                remove_tree(snapshot.parent)
            self._snapshots.clear()
        _log.debug("local sandbox closed")
