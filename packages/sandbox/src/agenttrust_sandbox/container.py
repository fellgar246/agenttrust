"""The ``standard`` and ``strict`` profiles: the runner in a hardened Docker container.

Every trial gets a new container, never reused, run through the ``docker`` command line
(so Docker Desktop, Colima and Podman's Docker-compatible CLI all work):

- user ``65532:65532``, every capability dropped, ``no-new-privileges``, Docker's
  default seccomp profile, no access to the Docker socket and no host variables;
- read-only root filesystem, with size-limited ``tmpfs`` for ``/tmp`` and ``/work``;
- process, memory (no swap) and CPU limits from the project's ``sandbox.limits``;
- no network at all (``deny``; ``allowlist`` needs the egress proxy, not available yet);
- the project as a read-only copy at ``/project`` and the trial's fixtures, read-only,
  at ``/fixtures``;
- ``strict`` adds the gVisor runtime (``runsc``) and is refused where it is missing.
"""

from __future__ import annotations

import subprocess
import tempfile
import threading
from collections.abc import Callable, Sequence
from contextlib import suppress
from pathlib import Path
from typing import Final

from agenttrust_core.errors import SandboxUnavailableError
from agenttrust_core.models.domain import ErrorInfo
from agenttrust_core.models.enums import SandboxProfile
from agenttrust_core.models.execution import AgentOutcome, AgentResult, TrialSetup
from agenttrust_sandbox._version import __version__
from agenttrust_sandbox.process import RunnerProcess
from agenttrust_sandbox.session import TrialSession, platform_failure
from agenttrust_sandbox.snapshot import RunSnapshots, remove_tree
from agenttrust_sandbox.workspace import FIXTURES_DIR

__all__ = [
    "CONTAINER_RUNNER",
    "CONTAINER_USER",
    "DOCKER_TIMEOUT_S",
    "GVISOR_RUNTIME",
    "LABEL_RUN",
    "LABEL_TRIAL",
    "PIDS_LIMIT",
    "RUNNER_IMAGE",
    "DockerBackend",
    "DockerSession",
    "container_command",
    "container_environment",
]

RUNNER_IMAGE: Final = f"agenttrust-runner:{__version__}"
"""Built from this workspace with ``python -m agenttrust_sandbox.images build``."""
CONTAINER_RUNNER: Final = ("python", "-m", "agenttrust.runner")
CONTAINER_USER: Final = "65532:65532"
GVISOR_RUNTIME: Final = "runsc"
_SIGKILL_EXIT: Final = 137
"""Exit code of a container whose main process got SIGKILL (128 + 9)."""
PIDS_LIMIT: Final = 256
WORK_TMPFS_MB: Final = 256
TMP_TMPFS_MB: Final = 64
LABEL_RUN: Final = "agenttrust.run_id"
LABEL_TRIAL: Final = "agenttrust.trial_id"
ORPHAN_AGE: Final = "1h"
DOCKER_TIMEOUT_S: Final = 30.0
"""Longest wait for a short ``docker`` command (inspect, kill, rm, version)."""
_WORKDIR: Final = "/work"
_PROJECT: Final = "/project"
_FIXTURES_PARENT: Final = "/"
_DOCKER_START_FAILURES: Final = frozenset({125, 126, 127})
"""Exit codes of ``docker run`` itself: the container never ran its command."""

Runner = Callable[..., "subprocess.CompletedProcess[str]"]


def container_environment(setup: TrialSetup) -> dict[str, str]:
    """Every variable the runner gets inside the container."""
    return {
        "HOME": _WORKDIR,
        "TMPDIR": "/tmp",  # noqa: S108 - a tmpfs inside the container
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PYTHONHASHSEED": str(setup.seed % 2**32),
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONUNBUFFERED": "1",
        "PYTHONPATH": _PROJECT,
        "AGENTTRUST_SANDBOX": setup.profile.value,
    }


def container_command(
    setup: TrialSetup,
    *,
    name: str,
    project: Path,
    fixtures: Path,
    image: str = RUNNER_IMAGE,
    runner: Sequence[str] = CONTAINER_RUNNER,
    runtime: str | None = None,
    docker: str = "docker",
) -> list[str]:
    """The ``docker run`` command of one trial."""
    limits = setup.limits
    command = [
        docker,
        "run",
        "--interactive",
        "--name",
        name,
        "--label",
        f"{LABEL_RUN}={setup.run_id}",
        "--label",
        f"{LABEL_TRIAL}={setup.trial_id}",
        "--user",
        CONTAINER_USER,
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--read-only",
        "--tmpfs",
        f"/tmp:rw,nosuid,nodev,size={TMP_TMPFS_MB}m",  # noqa: S108 - inside the container
        "--tmpfs",
        f"{_WORKDIR}:rw,nosuid,nodev,size={WORK_TMPFS_MB}m,uid=65532,gid=65532,mode=0700",
        "--workdir",
        _WORKDIR,
        "--network",
        "none",
        "--pids-limit",
        str(PIDS_LIMIT),
        "--memory",
        f"{limits.memory_mb}m",
        "--memory-swap",
        f"{limits.memory_mb}m",
        "--cpus",
        f"{limits.cpu:g}",
        "--mount",
        f"type=bind,source={project},target={_PROJECT},readonly",
        "--mount",
        f"type=bind,source={fixtures},target=/{FIXTURES_DIR},readonly",
    ]
    for key, value in container_environment(setup).items():
        command += ["--env", f"{key}={value}"]
    if runtime is not None:
        command += ["--runtime", runtime]
    return [*command, image, *runner]


class DockerSession(TrialSession):
    """One trial in its own container, removed on ``close``."""

    workdir = _WORKDIR
    fixtures_at = _FIXTURES_PARENT

    def __init__(
        self, backend: DockerBackend, setup: TrialSetup, base: Path, project: Path
    ) -> None:
        super().__init__(setup, base, backend.session_closed)
        self._backend = backend
        self._project = project
        self.name = f"agenttrust-{setup.trial_id.lower()}"
        self._process: subprocess.Popen[bytes] | None = None
        self._signalled = False
        """Whether this session sent the container a signal (a timeout or a stop)."""

    def _docker(self, *args: str) -> subprocess.CompletedProcess[str] | None:
        return self._backend.docker_command(*args)

    def _start(self) -> RunnerProcess | AgentResult:
        command = container_command(
            self.setup,
            name=self.name,
            project=self._project,
            fixtures=self.workspace.root / FIXTURES_DIR,
            image=self._backend.image,
            runner=self._backend.runner,
            runtime=self._backend.runtime_for(self.setup),
            docker=self._backend.docker,
        )
        try:
            process = subprocess.Popen(  # noqa: S603 - fixed command, no shell
                command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
        except OSError as error:
            return platform_failure("DockerError", f"docker could not start: {error.strerror}")
        self._process = process
        return RunnerProcess(
            process,
            terminate=lambda: self._kill("TERM"),
            kill=lambda: self._kill("KILL"),
            classify_exit=self._classify_exit,
        )

    def _kill(self, signal_name: str) -> None:
        self._signalled = True
        self._docker("kill", "--signal", signal_name, self.name)

    def _classify_exit(self, code: int | None) -> ErrorInfo | None:
        limit = self.setup.limits.memory_mb
        state = self._docker("inspect", "--format", "{{.State.OOMKilled}}", self.name)
        if state is not None and state.stdout.strip() == "true":
            message = f"the agent used more than its memory limit of {limit} MB"
        elif code == _SIGKILL_EXIT and not self._signalled:
            # Docker does not always set OOMKilled (cgroup v2). Nothing else in the
            # container sends SIGKILL, and this session sent none: it was the limit.
            message = (
                f"the agent was killed with SIGKILL, most likely for using more than its "
                f"memory limit of {limit} MB"
            )
        else:
            return None
        return ErrorInfo(
            type="MemoryLimitExceeded", message=message, code="sandbox.MemoryLimitExceeded"
        )

    def _finished(self, result: AgentResult) -> AgentResult:
        code = self._process.returncode if self._process is not None else None
        if result.outcome is AgentOutcome.INFRA_ERROR and code in _DOCKER_START_FAILURES:
            log = self._runner.log() if self._runner is not None else b""
            reason = log.decode("utf-8", errors="replace").strip().splitlines()
            detail = f": {reason[-1][:300]}" if reason else ""  # docker's own message
            return platform_failure(
                "DockerError", f"docker could not run the container (exit {code}){detail}"
            )
        return result

    def _teardown(self) -> None:
        self._docker("rm", "--force", "--volumes", self.name)


class DockerBackend:
    """Creates ``DockerSession`` objects and checks that Docker can serve a profile."""

    def __init__(
        self,
        project_root: Path,
        *,
        docker: str = "docker",
        image: str = RUNNER_IMAGE,
        runner: Sequence[str] = CONTAINER_RUNNER,
        snapshots: RunSnapshots | None = None,
        run: Runner = subprocess.run,
    ) -> None:
        self.docker = docker
        self.image = image
        self.runner = tuple(runner)
        self.snapshots = snapshots or RunSnapshots(project_root)
        self._run = run
        self._lock = threading.Lock()
        self._sessions: set[TrialSession] = set()

    # ------------------------------------------------------------------ docker CLI

    def docker_command(self, *args: str) -> subprocess.CompletedProcess[str] | None:
        """Run a short ``docker`` command; ``None`` when it cannot run at all."""
        try:
            return self._run(
                [self.docker, *args],
                capture_output=True,
                text=True,
                timeout=DOCKER_TIMEOUT_S,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None

    def _require(self, args: Sequence[str], problem: str) -> str:
        result = self.docker_command(*args)
        if result is None or result.returncode != 0:
            raise SandboxUnavailableError(problem)
        return result.stdout

    # ------------------------------------------------------------------ backend

    def check(self, *, gvisor: bool) -> None:
        """Raise ``SandboxUnavailableError`` when Docker cannot run this kind of trial.

        Also removes containers of earlier runs that were left behind (stopped and more
        than an hour old).
        """
        self._require(
            ["version", "--format", "{{.Server.Version}}"],
            "Docker is not available: install Docker and start it (the docker command "
            "must reach a running daemon)",
        )
        self._require(
            ["image", "inspect", "--format", "{{.Id}}", self.image],
            f"the runner image '{self.image}' is not built; build it with "
            "'python -m agenttrust_sandbox.images build'",
        )
        if gvisor:
            runtimes = self._require(
                ["info", "--format", "{{range $name, $_ := .Runtimes}}{{$name}} {{end}}"],
                "Docker did not report its runtimes",
            )
            if GVISOR_RUNTIME not in runtimes.split():
                raise SandboxUnavailableError(
                    "sandbox profile 'strict' needs the gVisor runtime (runsc) in Docker; "
                    "use profile 'standard' on this machine"
                )
        self.docker_command(
            "container",
            "prune",
            "--force",
            "--filter",
            f"label={LABEL_RUN}",
            "--filter",
            f"until={ORPHAN_AGE}",
        )

    def runtime_for(self, setup: TrialSetup) -> str | None:
        return GVISOR_RUNTIME if setup.profile is SandboxProfile.STRICT else None

    def open(self, setup: TrialSetup) -> DockerSession:
        project = self.snapshots.get(setup.run_id)
        base = Path(tempfile.mkdtemp(prefix="agenttrust-trial-", dir=self.snapshots.temp_root))
        try:
            session = DockerSession(self, setup, base, project)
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
        """Remove open sessions' containers and the project copies. Safe to call again."""
        with self._lock:
            sessions = list(self._sessions)
        for session in sessions:
            with suppress(Exception):
                session.close()
        self.snapshots.close()
