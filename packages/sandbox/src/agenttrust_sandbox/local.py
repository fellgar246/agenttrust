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
from agenttrust_core.models.execution import AgentResult, TrialSetup
from agenttrust_sandbox.process import RunnerProcess
from agenttrust_sandbox.session import TrialSession, platform_failure
from agenttrust_sandbox.snapshot import RunSnapshots, remove_tree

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


def runner_environment(
    workdir: Path,
    *,
    seed: int,
    project: Path,
    tool_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Every variable the runner gets; nothing comes from the parent environment.

    ``tool_env`` is the host variables this trial's live tools declared. A mock or
    replay trial passes none.
    """
    path = os.pathsep.join([str(Path(sys.executable).parent), "/usr/local/bin", "/usr/bin", "/bin"])
    environment = {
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
    environment.update(tool_env or {})
    return environment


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


class LocalSession(TrialSession):
    """One trial in a local process: the workspace is the agent's working directory."""

    def __init__(
        self, backend: LocalProcessBackend, setup: TrialSetup, base: Path, project: Path
    ) -> None:
        super().__init__(setup, base, backend.session_closed)
        self._backend = backend
        self._project = project
        self.workdir = self.fixtures_at = str(self.workspace.root)

    def _start(self) -> RunnerProcess | AgentResult:
        root = self.workspace.root
        try:
            process = subprocess.Popen(  # noqa: S603 - fixed command, no shell
                self._backend.runner_command,
                cwd=root,
                env=runner_environment(
                    root,
                    seed=self.setup.seed,
                    project=self._project,
                    tool_env=dict(self.setup.tool_env),
                ),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                process_group=0,
            )
        except OSError as error:
            return platform_failure(
                "RunnerStartError", f"the runner could not start: {error.strerror}"
            )
        limit_memory(process.pid, self.setup.limits.memory_mb)
        return RunnerProcess(
            process,
            terminate=lambda: _signal_group(process.pid, signal.SIGTERM),
            kill=lambda: _signal_group(process.pid, signal.SIGKILL),
            max_blocked=self.setup.limits.max_blocked,
            profile=self.setup.profile,
        )


class LocalProcessBackend:
    """Creates ``LocalSession`` objects; one read-only project copy per run."""

    def __init__(
        self,
        project_root: Path,
        *,
        runner_command: Sequence[str] = DEFAULT_RUNNER,
        snapshots: RunSnapshots | None = None,
    ) -> None:
        self.runner_command = tuple(runner_command)
        self.snapshots = snapshots or RunSnapshots(project_root)
        self._lock = threading.Lock()
        self._sessions: set[TrialSession] = set()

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

    def open(self, setup: TrialSetup) -> LocalSession:
        project = self.snapshots.get(setup.run_id)
        base = Path(tempfile.mkdtemp(prefix="agenttrust-trial-", dir=self.snapshots.temp_root))
        try:
            session = LocalSession(self, setup, base, project)
        except BaseException:
            remove_tree(base)
            raise
        with self._lock:
            self._sessions.add(session)
        return session

    def session_closed(self, session: TrialSession) -> None:
        with self._lock:
            self._sessions.discard(session)

    def close(self) -> None:
        """Close open sessions and delete the project copies. Safe to call again."""
        with self._lock:
            sessions = list(self._sessions)
        for session in sessions:
            with suppress(Exception):
                session.close()
        self.snapshots.close()
