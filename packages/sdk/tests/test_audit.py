"""The runner audit hook: what it reports, what it ignores, and what it never does."""

from __future__ import annotations

import contextlib
import ctypes
import os
import socket
import subprocess
from pathlib import Path

import pytest

from agenttrust.runner import _send_audit
from agenttrust.runner import audit as audit_module
from agenttrust.runner.audit import MAX_AUDIT_MESSAGES, install
from agenttrust_core.models.execution import AuditMessage

pytestmark = pytest.mark.filterwarnings("ignore::ResourceWarning")


@pytest.fixture(autouse=True)
def _stop_reporting() -> object:
    yield
    install(None)


def _capture() -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []

    def send(event: str, target: str) -> None:
        found.append((event, target))

    install(send)
    return found


def _open(path: str, mode: str = "r") -> None:
    with contextlib.suppress(OSError), Path(path).open(mode):
        return


def _connect(host: str, port: int) -> None:
    with contextlib.suppress(OSError):
        socket.create_connection((host, port), timeout=0.2).close()


def test_each_event_type_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        monkeypatch.delenv(name, raising=False)
    found = _capture()
    _open("/etc/shadow")
    _open("/proc/sys/kernel/hostname")
    _open("/sys/kernel/profiling", "w")
    _connect("203.0.113.1", 9)
    socket.getaddrinfo("203.0.113.1", 9)  # an address, so no lookup is reported
    subprocess.Popen(
        ["/bin/echo", "secret-value"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    ).wait()
    with contextlib.suppress(AttributeError):
        assert ctypes.CDLL(None).mount is not None
    events = {event for event, _target in found}
    assert {"open", "connect", "exec", "ctypes"} <= events
    assert all("secret-value" not in target for _event, target in found)
    assert ("exec", "echo") in found
    assert ("ctypes", "mount") in found


def test_loopback_proxy_addresses_and_ordinary_files_are_ignored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HTTP_PROXY", "http://trial:token@agenttrust-proxy:3128")
    found = _capture()
    _connect("127.0.0.1", 1)
    socket.getaddrinfo("localhost", 9)
    socket.getaddrinfo("127.0.0.1", 9)
    (tmp_path / "notes.txt").write_text("hello", encoding="utf-8")
    _open("/etc/passwd")
    ignored = audit_module._classify("socket.connect", (None, ("agenttrust-proxy", 3128)))
    resolved = audit_module._classify("socket.getaddrinfo", ("agenttrust-proxy", 80, 0, 0, 0))
    by_port = audit_module._classify("socket.connect", (None, ("203.0.113.9", 3128)))
    kept = audit_module._classify("socket.connect", (None, ("203.0.113.9", 9)))
    looked_up = audit_module._classify("socket.getaddrinfo", ("evil.example", 80, 0, 0, 0))
    assert ignored is None
    assert resolved is None
    assert by_port == ("connect", "203.0.113.9:3128")  # the proxy's port, not its address
    assert kept == ("connect", "203.0.113.9:9")
    assert looked_up == ("resolve", "evil.example")
    assert found == []


def test_exec_reports_the_program_name_only() -> None:
    command = audit_module._classify("os.system", (b"echo secret-value",))
    spawned = audit_module._classify(
        "os.posix_spawn", ("/usr/bin/python3", ["python3", "secret-value"], None)
    )
    assert command == ("exec", "echo")
    assert spawned == ("exec", "python3")
    assert "secret-value" not in str(command)
    assert "secret-value" not in str(spawned)


def test_sensitive_paths_symbols_and_ordinary_calls() -> None:
    assert audit_module._classify("socket.connect", (None, "/var/run/docker.sock")) == (
        "connect",
        "/var/run/docker.sock",
    )
    assert audit_module._classify("socket.connect", (None, "/tmp/app.sock")) is None  # noqa: S108
    assert audit_module._classify("socket.connect", (None, ())) is None
    assert audit_module._classify("ctypes.dlopen", (None,)) is None
    assert audit_module._classify("ctypes.dlopen", ("/lib/mount.so",)) == ("ctypes", "mount")
    assert audit_module._classify("ctypes.dlsym", (object(), "printf")) is None
    assert audit_module._classify("open", ("/proc/1/mem", "rb", 0)) == ("open", "/proc/1/mem")
    assert audit_module._classify("open", ("/etc/passwd", "w", 0)) == ("open", "/etc/passwd")
    assert audit_module._classify("open", ("/etc/passwd", "r", 0)) is None
    assert audit_module._classify("open", ("/sys/class/net", "r", os.O_RDONLY)) is None
    assert audit_module._classify("open", ("/sys/class/net", "r", os.O_WRONLY)) == (
        "open",
        "/sys/class/net",
    )
    assert audit_module._classify("subprocess.Popen", (None, ["echo", "secret-value"])) == (
        "exec",
        "echo",
    )
    assert audit_module._classify("os.system", (b"",)) is None
    assert audit_module._classify("not.an.event", ()) is None
    renamed = audit_module._classify("socket.getaddrinfo", ("evil\n.example", None, 0, 0, 0))
    assert renamed == ("resolve", "evil .example")


def test_a_cleared_sender_reports_nothing() -> None:
    found = _capture()
    install(None)
    _open("/etc/shadow")
    assert found == []


def test_a_long_target_is_capped() -> None:
    path = "/usr/bin/" + ("a" * 400)
    reported = audit_module._classify("os.exec", (path, [], None))
    assert reported is not None
    assert len(reported[1]) == 253


def test_the_hook_sends_at_most_two_hundred_messages() -> None:
    found = _capture()
    for _ in range(MAX_AUDIT_MESSAGES + 5):
        _open("/etc/shadow")
    assert len(found) == MAX_AUDIT_MESSAGES


def test_the_hook_does_not_recurse_or_raise() -> None:
    found: list[tuple[str, str]] = []

    def send(event: str, target: str) -> None:
        found.append((event, target))
        _open("/etc/shadow")
        raise RuntimeError("the reporter failed")

    install(send)
    _open("/etc/shadow")
    assert len(found) == 1


def test_writing_the_protocol_descriptor_is_not_an_event() -> None:
    found = _capture()
    read, write = os.pipe()
    try:
        os.write(write, b'{"kind":"audit"}\n')
    finally:
        os.close(read)
        os.close(write)
    assert found == []


def test_the_hook_function_handles_every_decision(monkeypatch: pytest.MonkeyPatch) -> None:
    """Call the hook directly: the interpreter does not trace it when Python raises it."""
    found = _capture()
    audit_module._local.busy = True
    audit_module._audit("open", ("/etc/shadow", "r", 0))
    audit_module._local.busy = False
    assert found == []
    audit_module._audit("open", ("/tmp/notes.txt", "w", 0))  # noqa: S108
    audit_module._audit("open", ())
    audit_module._audit("socket.connect", (None, (None, 9)))
    audit_module._audit("socket.getaddrinfo", (None, None, 0, 0, 0))
    assert found == []
    install(None)
    audit_module._audit("open", ("/etc/shadow", "r", 0))
    assert found == []

    def fail(event: str, target: str) -> None:
        raise RuntimeError(event + target)

    def explode(event: str, args: tuple[object, ...]) -> tuple[str, str] | None:
        raise RuntimeError(event + str(args))

    install(fail)
    audit_module._audit("open", ("/etc/shadow", "r", 0))
    classify = audit_module._classify
    monkeypatch.setattr(audit_module, "_classify", explode)
    audit_module._audit("open", ("/etc/shadow", "r", 0))
    assert not getattr(audit_module._local, "busy", False)
    assert classify("open", ("/etc/shadow/extra", "r")) == ("open", "/etc/shadow/extra")
    assert classify("open", ("/var/run/docker.sock", "rb")) == ("open", "/var/run/docker.sock")
    assert classify("open", ("/proc/kcore", "rb")) == ("open", "/proc/kcore")
    assert classify("open", ("/proc/sysrq-trigger", "w")) == ("open", "/proc/sysrq-trigger")
    assert classify("open", ("/proc/sys/kernel/hostname", "r")) == (
        "open",
        "/proc/sys/kernel/hostname",
    )
    assert classify("open", ("/proc/1/status", "r")) is None
    assert classify("open", ("/etc/passwd", b"ab", 0)) == ("open", "/etc/passwd")
    assert classify("open", ("/sys/class/net", "r", "nope")) is None
    assert classify("socket.connect", (None, ("localhost", 9))) is None
    assert classify("socket.getaddrinfo", ("203.0.113.1", 9, 0, 0, 0)) is None
    assert classify("subprocess.Popen", ("/bin/echo", ["echo", "secret"])) == ("exec", "echo")
    assert classify("subprocess.Popen", (None, "echo")) is None
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HTTP_PROXY", "http://")
    install(fail)
    assert classify("socket.connect", (None, ("203.0.113.8", 9))) == ("connect", "203.0.113.8:9")
    monkeypatch.setenv("https_proxy", "agenttrust-proxy:3128")
    install(fail)
    assert classify("socket.getaddrinfo", ("agenttrust-proxy", None, 0, 0, 0)) is None


def test_the_proxy_is_read_once_and_matched_by_address(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HTTP_PROXY", "http://trial:token@127.0.0.1:3128")
    monkeypatch.setenv("HTTPS_PROXY", "https://proxy.invalid")  # does not resolve
    monkeypatch.setenv("http_proxy", "http://bad-port:notaport")
    found = _capture()
    classify = audit_module._classify
    assert classify("socket.connect", (None, ("127.0.0.1", 3128))) is None
    assert classify("socket.getaddrinfo", ("proxy.invalid", 443, 0, 0, 0)) is None
    assert classify("socket.connect", (None, ("proxy.invalid", 443))) is None
    assert classify("socket.getaddrinfo", ("bad-port", 80, 0, 0, 0)) == ("resolve", "bad-port")
    # The agent points the proxy variable somewhere else: the hook keeps what it read.
    monkeypatch.setenv("HTTP_PROXY", "http://169.254.169.254:80")
    assert classify("socket.connect", (None, ("169.254.169.254", 80))) == (
        "connect",
        "169.254.169.254:80",
    )
    assert found == []  # resolving the proxy at install time is not reported


def test_the_runner_drops_an_audit_event_it_does_not_understand() -> None:
    sent: list[AuditMessage] = []

    class Writer:
        def send(self, message: AuditMessage) -> None:
            sent.append(message)

    writer = Writer()
    _send_audit(writer, "nope", "/etc/shadow")  # type: ignore[arg-type]
    _send_audit(writer, "open", "")  # type: ignore[arg-type]
    _send_audit(writer, "open", "/etc/shadow")  # type: ignore[arg-type]
    assert len(sent) == 1
    assert sent[0].event == "open"
    assert sent[0].target == "/etc/shadow"


def test_install_replaces_the_sender_and_adds_the_hook_once() -> None:
    first: list[str] = []
    second: list[str] = []
    install(lambda event, target: first.append(event))
    install(lambda event, target: second.append(event))
    _open("/etc/shadow")
    assert first == []
    assert second == ["open"]
