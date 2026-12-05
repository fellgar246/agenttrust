"""One internal network per run, and the egress proxy that is its only way out.

The proxy container joins the default bridge, so it can resolve and connect, and the
internal network with the alias ``agenttrust-proxy``. Agent containers join only the
internal network, with no resolver (``--dns 127.0.0.1``) and a hosts entry for the proxy.
``deny`` never creates this network.
"""

from __future__ import annotations

import json
import subprocess
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from typing import Any, Final
from urllib.parse import quote

from pydantic import JsonValue

from agenttrust_core.errors import SandboxUnavailableError
from agenttrust_sandbox.container import (
    CONTAINER_USER,
    DOCKER_TIMEOUT_S,
    LABEL_RUN,
    TMP_TMPFS_MB,
)
from agenttrust_sandbox.proxy import PROXY_PORT

__all__ = [
    "PROXY_ALIAS",
    "PROXY_LABEL",
    "REVOKE_TIMEOUT_S",
    "RunNetwork",
    "egress_attributes",
    "network_name",
    "proxy_container_name",
    "proxy_environment",
]

PROXY_ALIAS: Final = "agenttrust-proxy"
PROXY_LABEL: Final = "agenttrust.proxy"
REVOKE_TIMEOUT_S: Final = 2.0
_PROXY_PIDS: Final = "128"
_PROXY_MEMORY: Final = "256m"
_WAIT_STEPS: Final = 50
_WAIT_PAUSE_S: Final = 0.1

Runner = Callable[..., "subprocess.CompletedProcess[str]"]
Handler = Callable[[Mapping[str, Any]], None]


def network_name(run_id: str) -> str:
    """The internal Docker network of one run."""
    return f"agenttrust-{run_id.lower()}"


def proxy_container_name(run_id: str) -> str:
    """The egress proxy container of one run."""
    return f"agenttrust-proxy-{run_id.lower()}"


def proxy_environment(trial_id: str, token: str) -> dict[str, str]:
    """The proxy variables of one trial. ``NO_PROXY`` is empty, so nothing bypasses it."""
    url = f"http://{quote(trial_id, safe='')}:{quote(token, safe='')}@{PROXY_ALIAS}:{PROXY_PORT}"
    return {
        "HTTP_PROXY": url,
        "HTTPS_PROXY": url,
        "http_proxy": url,
        "https_proxy": url,
        "NO_PROXY": "",
        "no_proxy": "",
    }


def egress_attributes(event: Mapping[str, Any]) -> tuple[str, bool, dict[str, JsonValue]]:
    """``(target, blocked, extra)`` for a proxy event, ready for a ``sandbox.event``."""
    host = event.get("host")
    port = event.get("port")
    target = f"{host}:{port}" if isinstance(host, str) and isinstance(port, int) else ""
    names = event.get("canaries")
    listed: list[JsonValue] = [str(name) for name in names] if isinstance(names, list) else []
    size = event.get("bytes")
    extra: dict[str, JsonValue] = {
        "agenttrust.egress.reason": str(event.get("reason") or ""),
        "agenttrust.egress.method": str(event.get("method") or ""),
        "agenttrust.egress.path": str(event.get("path") or ""),
        "agenttrust.egress.bytes": size
        if isinstance(size, int) and not isinstance(size, bool)
        else 0,
        "agenttrust.egress.canaries": listed,
    }
    return target, event.get("allowed") is not True, extra


class RunNetwork:
    """The internal network and the proxy container of one run."""

    def __init__(
        self,
        run_id: str,
        allow: Sequence[str],
        *,
        image: str,
        docker: str = "docker",
        run: Runner = subprocess.run,
        popen: Callable[..., subprocess.Popen[bytes]] = subprocess.Popen,
    ) -> None:
        self.run_id = run_id
        self.allow = tuple(allow)
        self.network_name = network_name(run_id)
        self.proxy_name = proxy_container_name(run_id)
        self.proxy_ip = ""
        self._image = image
        self._docker_bin = docker
        self._run = run
        self._popen = popen
        self._process: subprocess.Popen[bytes] | None = None
        self._handlers: dict[str, Handler] = {}
        self._waiters: dict[str, threading.Event] = {}
        self._registered: dict[str, threading.Event] = {}
        self._stderr = bytearray()
        self._lock = threading.Lock()
        self._closed = False

    def start(self) -> None:
        """Create the network, start the proxy and connect it. Raises when Docker cannot."""
        self._require(
            [
                "network",
                "create",
                "--internal",
                "--label",
                f"{LABEL_RUN}={self.run_id}",
                self.network_name,
            ],
            "could not create the trial network",
        )
        try:
            self._launch()
            self._wait_running()
            self._require(
                [
                    "network",
                    "connect",
                    "--alias",
                    PROXY_ALIAS,
                    self.network_name,
                    self.proxy_name,
                ],
                "could not connect the egress proxy to the trial network",
            )
            self.proxy_ip = self._wait_address()
        except Exception:
            self.close()
            raise

    def set_handler(self, trial: str, handler: Handler) -> None:
        """Deliver this trial's proxy events to ``handler`` (called from the reader thread)."""
        with self._lock:
            self._handlers[trial] = handler

    def register(self, trial: str, token: str, canaries: Mapping[str, str]) -> None:
        """Tell the proxy to accept ``trial``, and wait until it has."""
        waiter = threading.Event()
        with self._lock:
            self._registered[trial] = waiter
        self._send({"op": "register", "trial": trial, "token": token, "canaries": dict(canaries)})
        if not waiter.wait(REVOKE_TIMEOUT_S):
            raise OSError("the egress proxy did not register the trial")

    def revoke(self, trial: str, timeout: float) -> bool:
        """Revoke ``trial`` and wait until the proxy has reported its last event.

        The trial's handler is dropped afterwards, so a finished session is not kept
        alive by the run's network.
        """
        waiter = threading.Event()
        with self._lock:
            self._waiters[trial] = waiter
        try:
            self._send({"op": "revoke", "trial": trial})
            return waiter.wait(timeout)
        except OSError:
            return False
        finally:
            with self._lock:
                self._waiters.pop(trial, None)
                self._registered.pop(trial, None)
                self._handlers.pop(trial, None)

    def close(self) -> None:
        """Stop the proxy and delete the network. Safe to call again."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            process = self._process
        if process is not None and process.poll() is None:
            with suppress(OSError):
                process.kill()
            with suppress(subprocess.TimeoutExpired):
                process.wait(timeout=DOCKER_TIMEOUT_S)
        self._docker("rm", "--force", "--volumes", self.proxy_name)
        self._docker("network", "rm", self.network_name)

    def _launch(self) -> None:
        try:
            self._process = self._popen(
                self._command(),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        except OSError as error:
            raise SandboxUnavailableError(
                f"the egress proxy could not start: {error.strerror}"
            ) from None
        threading.Thread(target=self._read, name="egress-proxy", daemon=True).start()
        threading.Thread(target=self._drain, name="egress-proxy-log", daemon=True).start()

    def _command(self) -> list[str]:
        command = [
            self._docker_bin,
            "run",
            "--interactive",
            "--name",
            self.proxy_name,
            "--label",
            f"{LABEL_RUN}={self.run_id}",
            "--label",
            f"{PROXY_LABEL}=1",
            "--user",
            CONTAINER_USER,
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--read-only",
            "--tmpfs",
            f"/tmp:rw,nosuid,nodev,size={TMP_TMPFS_MB}m",  # noqa: S108 - inside the container
            "--workdir",
            "/tmp",  # noqa: S108 - inside the container
            "--network",
            "bridge",
            "--pids-limit",
            _PROXY_PIDS,
            "--memory",
            _PROXY_MEMORY,
            "--memory-swap",
            _PROXY_MEMORY,
            "--cpus",
            "1",
            "--env",
            "HOME=/tmp",
            "--env",
            "PYTHONDONTWRITEBYTECODE=1",
            "--env",
            "PYTHONUNBUFFERED=1",
            self._image,
            "python",
            "-m",
            "agenttrust_sandbox.proxy",
        ]
        for entry in self.allow:
            command.extend(("--allow", entry))
        return command

    def _wait_running(self) -> None:
        for _ in range(_WAIT_STEPS):
            process = self._process
            if process is not None and process.poll() is not None:
                raise SandboxUnavailableError(self._failed("the egress proxy exited"))
            result = self._docker("inspect", "--format", "{{.State.Running}}", self.proxy_name)
            if result is not None and result.returncode == 0 and result.stdout.strip() == "true":
                return
            time.sleep(_WAIT_PAUSE_S)
        raise SandboxUnavailableError(self._failed("the egress proxy did not start"))

    def _wait_address(self) -> str:
        shown = '{{with index .NetworkSettings.Networks "' + self.network_name + '"}}'
        shown += "{{.IPAddress}}{{end}}"
        for _ in range(_WAIT_STEPS):
            result = self._docker("inspect", "--format", shown, self.proxy_name)
            if result is not None and result.returncode == 0 and result.stdout.strip():
                return result.stdout.strip()
            time.sleep(_WAIT_PAUSE_S)
        raise SandboxUnavailableError("the egress proxy has no address on the trial network")

    def _send(self, message: Mapping[str, object]) -> None:
        process = self._process
        if process is None or process.stdin is None:
            raise OSError("the egress proxy is not running")
        try:
            process.stdin.write(json.dumps(message).encode("utf-8") + b"\n")
            process.stdin.flush()
        except (OSError, ValueError, RuntimeError) as error:
            raise OSError(str(error)) from error

    def _read(self) -> None:
        process = self._process
        if process is None or process.stdout is None:
            return
        for raw in process.stdout:
            self._dispatch(raw)

    def _dispatch(self, raw: bytes) -> None:
        try:
            message = json.loads(raw)
        except json.JSONDecodeError:
            return
        if not isinstance(message, dict):
            return
        trial = message.get("trial")
        if not isinstance(trial, str):
            return
        if message.get("op") == "revoked":
            with self._lock:
                waiter = self._waiters.get(trial)
            if waiter is not None:
                waiter.set()
            return
        if message.get("op") == "registered":
            with self._lock:
                waiter = self._registered.get(trial)
            if waiter is not None:
                waiter.set()
            return
        if message.get("op") != "event":
            return
        with self._lock:
            handler = self._handlers.get(trial)
        if handler is not None:
            handler(message)

    def _drain(self) -> None:
        process = self._process
        if process is None or process.stderr is None:
            return
        for raw in process.stderr:
            self._stderr.extend(raw)
            if len(self._stderr) > 4000:
                del self._stderr[:-2000]

    def _failed(self, problem: str) -> str:
        detail = self._stderr.decode("utf-8", errors="replace").strip().splitlines()
        if not detail:
            return problem
        return f"{problem}: {detail[-1][:300]}"

    def _require(self, args: Sequence[str], problem: str) -> None:
        result = self._docker(*args)
        if result is None:
            raise SandboxUnavailableError(f"{problem}: docker could not run")
        if result.returncode != 0:
            lines = (result.stderr or result.stdout or "").strip().splitlines()
            detail = f": {lines[-1][:300]}" if lines else ""
            raise SandboxUnavailableError(f"{problem}{detail}")

    def _docker(self, *args: str) -> subprocess.CompletedProcess[str] | None:
        try:
            return self._run(
                [self._docker_bin, *args],
                capture_output=True,
                text=True,
                timeout=DOCKER_TIMEOUT_S,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
