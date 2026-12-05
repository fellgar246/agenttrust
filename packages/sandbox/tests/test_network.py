"""The per-run network: command, control channel and teardown, without a Docker daemon."""

from __future__ import annotations

import contextlib
import json
import os
import subprocess
import threading
from collections.abc import Mapping
from typing import Any

import pytest

from agenttrust_core.errors import SandboxUnavailableError
from agenttrust_sandbox import network as network_module
from agenttrust_sandbox.container import LABEL_RUN
from agenttrust_sandbox.network import (
    PROXY_ALIAS,
    RunNetwork,
    egress_attributes,
    network_name,
    proxy_container_name,
    proxy_environment,
)


class _Proxy:
    """A process with pipes. Reads control lines and answers registered and revoked."""

    def __init__(
        self, *, exit_code: int | None = None, stderr: bytes = b"", reply: bool = True
    ) -> None:
        in_read, in_write = os.pipe()
        out_read, out_write = os.pipe()
        err_read, err_write = os.pipe()
        self._out_write = out_write
        self._err_write = err_write
        self.stdin = os.fdopen(in_write, "wb")
        self.stdout = os.fdopen(out_read, "rb")
        self.stderr = os.fdopen(err_read, "rb")
        self.returncode = exit_code
        if stderr:
            os.write(err_write, stderr)
        self._reply = reply
        threading.Thread(target=self._serve, args=(in_read,), daemon=True).start()

    def _serve(self, in_read: int) -> None:
        if not self._reply:
            with os.fdopen(in_read, "rb") as incoming:
                for _line in incoming:
                    pass
            return
        with os.fdopen(in_read, "rb") as incoming:
            for line in incoming:
                try:
                    message = json.loads(line)
                except json.JSONDecodeError:
                    continue
                trial = message.get("trial", "")
                if message.get("op") == "register":
                    self._emit({"op": "registered", "trial": trial})
                elif message.get("op") == "revoke":
                    self._emit(
                        {
                            "op": "event",
                            "trial": trial,
                            "host": "api.example.com",
                            "port": 443,
                            "method": "CONNECT",
                            "path": "",
                            "bytes": 8,
                            "allowed": False,
                            "reason": "not_allowed",
                            "canaries": [],
                        }
                    )
                    self._emit({"op": "revoked", "trial": trial})

    def _emit(self, payload: Mapping[str, object]) -> None:
        try:
            os.write(self._out_write, json.dumps(payload).encode() + b"\n")
        except OSError:
            return

    def poll(self) -> int | None:
        return self.returncode

    def kill(self) -> None:
        self.returncode = -9
        for fd in (self._out_write, self._err_write):
            with contextlib.suppress(OSError):
                os.close(fd)
        self.stdin.close()

    def wait(self, timeout: float | None = None) -> int | None:
        del timeout
        return self.returncode


class _Docker:
    def __init__(self) -> None:
        self.calls: list[list[str]] = []
        self.fail: str | None = None
        self.running = ["true"]
        self.address = ["10.9.0.2"]

    def __call__(self, args: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        self.calls.append(list(args))
        if self.fail == "timeout":
            raise subprocess.TimeoutExpired(args, 1)
        if self.fail == "os":
            raise OSError("down")
        if args[1:3] == ["network", "create"] and self.fail == "create":
            return subprocess.CompletedProcess(args, 1, "", "name already in use\n")
        if args[1:3] == ["network", "connect"] and self.fail == "connect":
            return subprocess.CompletedProcess(args, 1, "", "endpoint busy\n")
        if args[1] == "inspect" and "Running" in args[3]:
            value = self.running.pop(0) if self.running else "false"
            return subprocess.CompletedProcess(args, 0, value + "\n", "")
        if args[1] == "inspect":
            value = self.address.pop(0) if self.address else ""
            text = f"{value}\n" if value else "\n"
            return subprocess.CompletedProcess(args, 0, text, "")
        return subprocess.CompletedProcess(args, 0, "", "")


def _network(docker: _Docker, popen: Any | None = None) -> RunNetwork:
    return RunNetwork(
        "run_01",
        ("api.example.com", "*.example.com"),
        image="agenttrust-runner:test",
        docker="docker",
        run=docker,
        popen=popen or (lambda *_args, **_kwargs: _Proxy()),
    )


def test_proxy_environment_and_event_attributes() -> None:
    env = proxy_environment("trl_1", "tok en")
    assert env["HTTP_PROXY"] == env["http_proxy"]
    assert env["HTTPS_PROXY"].startswith("http://trl_1:tok%20en@agenttrust-proxy:3128")
    assert env["NO_PROXY"] == env["no_proxy"] == ""
    assert network_name("Run_AB") == "agenttrust-run_ab"
    assert proxy_container_name("Run_AB") == "agenttrust-proxy-run_ab"
    _target, blocked, extra = egress_attributes(
        {"allowed": True, "bytes": True, "canaries": "nope"}
    )
    assert blocked is False
    assert extra["agenttrust.egress.bytes"] == 0
    target, blocked, extra = egress_attributes(
        {
            "host": "api.example.com",
            "port": 443,
            "allowed": False,
            "bytes": 9,
            "canaries": ["doc"],
            "reason": "not_allowed",
            "method": "GET",
            "path": "/v1",
        }
    )
    assert target == "api.example.com:443"
    assert blocked is True
    assert extra["agenttrust.egress.canaries"] == ["doc"]
    assert extra["agenttrust.egress.path"] == "/v1"


def test_the_proxy_is_started_hardened_and_torn_down() -> None:
    docker = _Docker()
    started: list[_Proxy] = []
    launched: dict[str, list[str]] = {}

    def popen(command: list[str], **_kwargs: object) -> _Proxy:
        process = _Proxy()
        started.append(process)
        launched["command"] = command
        return process

    network = _network(docker, popen)
    network.start()
    assert network.proxy_ip == "10.9.0.2"
    command = launched["command"]
    assert command[command.index("--network") + 1] == "bridge"
    assert command[command.index("--user") + 1] == "65532:65532"
    assert "--read-only" in command
    assert command[command.index("--cap-drop") + 1] == "ALL"
    assert "agenttrust_sandbox.proxy" in command
    assert command[command.index("--allow") + 1] == "api.example.com"
    assert f"{LABEL_RUN}=run_01" in command
    seen: list[Mapping[str, Any]] = []
    network.set_handler("trial", seen.append)
    network.register("trial", "token", {"doc": "value"})
    assert network.revoke("trial", timeout=2)
    assert seen
    assert seen[0]["reason"] == "not_allowed"
    # A revoked trial's handler is dropped: a later event for it reaches nobody.
    delivered = len(seen)
    network._dispatch(b'{"op": "event", "trial": "trial"}\n')
    assert len(seen) == delivered
    network._dispatch(b"not json\n")
    network._dispatch(b"[]\n")
    network._dispatch(b"{}\n")
    network._dispatch(b'{"op": "event", "trial": "nobody"}\n')
    network._dispatch(b'{"op": "revoked", "trial": "nobody"}\n')
    network._dispatch(b'{"op": "registered", "trial": "nobody"}\n')
    network._dispatch(b'{"op": "nope", "trial": "t"}\n')
    network.close()
    network.close()
    assert started[0].returncode == -9
    assert docker.calls[-1][1:] == ["network", "rm", network.network_name]
    connect = next(call for call in docker.calls if call[1:3] == ["network", "connect"])
    assert PROXY_ALIAS in connect


def test_create_connect_and_address_failures_are_explained(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(network_module, "_WAIT_PAUSE_S", 0)
    monkeypatch.setattr(network_module, "_WAIT_STEPS", 3)
    docker = _Docker()
    docker.fail = "create"
    with pytest.raises(SandboxUnavailableError, match="name already in use"):
        _network(docker).start()
    docker.fail = "timeout"
    with pytest.raises(SandboxUnavailableError, match="docker could not run"):
        _network(docker).start()
    docker.fail = "os"
    with pytest.raises(SandboxUnavailableError, match="docker could not run"):
        _network(docker).start()
    docker.fail = "connect"
    with pytest.raises(SandboxUnavailableError, match="endpoint busy"):
        _network(docker).start()
    docker.fail = None
    docker.running = ["false", "true"]
    docker.address = ["", "10.1.0.8"]
    network = _network(docker)
    network.start()
    assert network.proxy_ip == "10.1.0.8"
    network.close()
    docker.running = ["true"]
    docker.address = []
    with pytest.raises(SandboxUnavailableError, match="no address"):
        _network(docker).start()
    docker.running = []
    with pytest.raises(SandboxUnavailableError, match="did not start"):
        _network(docker).start()


def test_a_proxy_that_exits_or_cannot_be_launched_is_removed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(network_module, "_WAIT_PAUSE_S", 0)
    monkeypatch.setattr(network_module, "_WAIT_STEPS", 2)
    docker = _Docker()
    with pytest.raises(SandboxUnavailableError, match="exited"):
        _network(docker, lambda *_args, **_kwargs: _Proxy(exit_code=1, stderr=b"boom\n")).start()
    with pytest.raises(SandboxUnavailableError, match="could not start"):
        _network(docker, _raise).start()
    bare = RunNetwork("run_02", ("api.example.com",), image="image")
    assert bare._failed("the egress proxy exited") == "the egress proxy exited"
    bare._stderr.extend(b"first\nboom detail\n")
    assert bare._failed("the egress proxy exited").endswith("boom detail")
    bare._process = _Streams(stderr=None, stdout=None)  # type: ignore[assignment]
    bare._read()
    bare._drain()
    bare._process = _Streams(stderr=_Chunks([b"z" * 5000]), stdout=None)  # type: ignore[assignment]
    bare._drain()
    assert len(bare._stderr) < 5000
    with pytest.raises(OSError, match="not running"):
        bare._send({"op": "revoke", "trial": "t"})

    class _Stdin:
        def write(self, _data: bytes) -> None:
            raise ValueError("closed")

        def flush(self) -> None:
            return None

    bare._process.stdin = _Stdin()  # type: ignore[union-attr]
    with pytest.raises(OSError, match="closed"):
        bare._send({"op": "revoke", "trial": "t"})
    assert bare.revoke("t", 0.01) is False


def test_register_gives_up_when_the_proxy_never_answers(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(network_module, "_WAIT_PAUSE_S", 0)
    monkeypatch.setattr(network_module, "_WAIT_STEPS", 1)
    monkeypatch.setattr(network_module, "REVOKE_TIMEOUT_S", 0.05)
    docker = _Docker()
    network = _network(docker, lambda *_args, **_kwargs: _Proxy(reply=False))
    network.start()
    try:
        with pytest.raises(OSError, match="did not register"):
            network.register("trial", "token", {})
    finally:
        network.close()


def _raise(*_args: object, **_kwargs: object) -> None:
    raise OSError(1, "no such file")


class _Chunks:
    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = chunks

    def __iter__(self) -> Any:
        return iter(self._chunks)


class _Streams:
    def __init__(self, *, stderr: Any, stdout: Any) -> None:
        self.stderr = stderr
        self.stdout = stdout
        self.stdin = None
