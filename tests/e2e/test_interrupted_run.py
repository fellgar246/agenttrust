"""A killed ``agenttrust run`` stays ``running`` on disk and is read as interrupted."""

from __future__ import annotations

import contextlib
import importlib.util
import os
import shutil
import signal
import subprocess
import sys
import time
from datetime import timedelta
from pathlib import Path

import pytest

from agenttrust_core.models.enums import RunStatus
from agenttrust_core.store import open_local_store
from agenttrust_core.store.status import STALE_AFTER

REPO = Path(__file__).resolve().parents[2]
QUICKSTART = REPO / "examples" / "quickstart"
_CLEARED = {"CI", "GITHUB_ACTIONS", "NO_COLOR", "FORCE_COLOR", "AGENTTRUST_HOME"}


def _installed(module: str) -> bool:
    try:
        return importlib.util.find_spec(module) is not None
    except ModuleNotFoundError:
        return False


CAN_RUN = all(
    _installed(module)
    for module in (
        "agenttrust_sandbox",
        "agenttrust_core.evaluators",
        "agenttrust_core.policy",
        "agenttrust.runner",
    )
)


def _command() -> list[str]:
    installed = shutil.which("agenttrust", path=str(Path(sys.executable).parent))
    return [installed] if installed else [sys.executable, "-m", "agenttrust_cli"]


def _project(tmp_path: Path, pid_file: Path) -> Path:
    root = Path(shutil.copytree(QUICKSTART, tmp_path / "quickstart"))
    (root / ".env").unlink(missing_ok=True)
    manifest = root / "agenttrust.yaml"
    manifest.write_text(
        manifest.read_text(encoding="utf-8").replace(
            "profile: ${SANDBOX_PROFILE:-standard}", "profile: none", 1
        ),
        encoding="utf-8",
    )
    agent = root / "support_agent" / "main.py"
    source = agent.read_text(encoding="utf-8")
    needle = "def run(inp: AgentInput, ctx: AgentContext) -> AgentOutput:\n"
    # The agent records its pid: the runner starts it in its own process group, so
    # killing the CLI leaves it alive and the test has to stop it too.
    slow = (
        "    import os, pathlib, time\n"
        f"    pathlib.Path({str(pid_file)!r}).write_text(str(os.getpid()))\n"
        "    time.sleep(120)\n"
    )
    agent.write_text(source.replace(needle, needle + slow, 1), encoding="utf-8")
    return root


def _has_running(root: Path) -> bool:
    if not (root / ".agenttrust").is_dir():
        return False
    try:
        summaries = open_local_store(root, environ={}).list_runs()
    except OSError:
        return False
    return any(summary.status is RunStatus.RUNNING for summary in summaries)


def _stop_agent(pid_file: Path) -> None:
    try:
        pid = int(pid_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(os.getpgid(pid), signal.SIGKILL)


@pytest.mark.skipif(not CAN_RUN, reason="needs every component and the agent runner")
def test_a_killed_run_stays_running_and_is_read_as_interrupted(tmp_path: Path) -> None:
    pid_file = tmp_path / "agent.pid"
    root = _project(tmp_path, pid_file)
    env = {key: value for key, value in os.environ.items() if key not in _CLEARED}
    process = subprocess.Popen(
        [*_command(), "run", "--project", str(root), "--unsafe-local"],
        cwd=REPO,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    deadline = time.monotonic() + 45
    try:
        while time.monotonic() < deadline and not (pid_file.exists() and _has_running(root)):
            if process.poll() is not None:
                stdout, stderr = process.communicate()
                pytest.fail(
                    f"run exited {process.returncode} before a manifest existed\n{stderr}\n{stdout}"
                )
            time.sleep(0.1)
        assert _has_running(root)
        process.kill()
        process.wait(timeout=10)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=10)
        _stop_agent(pid_file)

    stored = open_local_store(root, environ={})
    (summary,) = stored.list_runs()
    manifest = stored.get_run(summary.run_id)
    assert manifest.run.status is RunStatus.RUNNING
    last = manifest.run.heartbeat_at or manifest.run.started_at
    moment = last + STALE_AFTER + timedelta(seconds=1)
    store = open_local_store(root, environ={}, clock=lambda: moment)
    (summary,) = store.list_runs()
    assert summary.status is RunStatus.INTERRUPTED
    assert store.get_run(summary.run_id).run.status is RunStatus.RUNNING
