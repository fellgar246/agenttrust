"""Allowlist trials: the only way out of the container is the egress proxy.

Opt-in (``pytest -m docker``). The proxy runs in the real runner image; the agent is the
fake runner copied on top of it. ``AGENTTRUST_INTERNET_TESTS=1`` enables the one test
that reaches ``https://example.com``.
"""

from __future__ import annotations

import os
import signal
import subprocess
import threading
import time
from pathlib import Path

import pytest
from sandbox_helpers import FAKE_RUNNER, make_invocation, make_setup

from agenttrust_core.models.config import NetworkConfig, SandboxLimits
from agenttrust_core.models.enums import NetworkMode, SandboxProfile
from agenttrust_core.models.execution import AgentOutcome
from agenttrust_core.models.trajectory import Trajectory
from agenttrust_sandbox.backends import ProfileBackend
from agenttrust_sandbox.container import CONTAINER_USER
from agenttrust_sandbox.images import docker_build
from agenttrust_sandbox.network import network_name, proxy_container_name

pytestmark = pytest.mark.docker

EGRESS_IMAGE = "agenttrust-egress-test:local"
ALLOW = NetworkConfig(mode=NetworkMode.ALLOWLIST, allow=("example.com",))


def _docker(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["docker", *args], capture_output=True, text=True, check=False)  # noqa: S607


def _gateway() -> str:
    result = _docker(
        "network", "inspect", "bridge", "--format", "{{range .IPAM.Config}}{{.Gateway}}{{end}}"
    )
    return result.stdout.strip() or "172.17.0.1"


@pytest.fixture(scope="module")
def egress_image(runner_image: str, tmp_path_factory: pytest.TempPathFactory) -> str:
    """The runner image plus the fake runner, so the proxy and the agent share it."""
    context = tmp_path_factory.mktemp("egress-image")
    (context / "fake_runner.py").write_bytes(FAKE_RUNNER.read_bytes())
    (context / "Dockerfile").write_text(
        f"FROM {runner_image}\n"
        "USER root\n"
        "COPY fake_runner.py /opt/agenttrust/fake_runner.py\n"
        f"USER {CONTAINER_USER}\n"
        "WORKDIR /work\n",
        encoding="utf-8",
    )
    docker_build(context, EGRESS_IMAGE)
    return EGRESS_IMAGE


def _backend(
    project: Path, image: str, behavior: str, *args: str, network: NetworkConfig = ALLOW
) -> ProfileBackend:
    return ProfileBackend(
        project,
        network,
        image=image,
        container_runner=("python", "-I", "/opt/agenttrust/fake_runner.py", behavior, *args),
    )


def _project(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    root.mkdir()
    (root / "app.py").write_text("def run(): ...\n", encoding="utf-8")
    return root


def test_allowlist_blocks_the_ways_out(
    egress_image: str, container_profile: SandboxProfile, tmp_path: Path
) -> None:
    gateway = _gateway()
    project = _project(tmp_path)
    backend = _backend(project, egress_image, "egress", gateway)
    setup = make_setup(
        project, profile=container_profile, network=ALLOW, limits=SandboxLimits(timeout_s=40)
    )
    session = backend.open(setup)
    try:
        result = session.run(make_invocation(setup))
    finally:
        session.close()
        backend.close()
    assert result.outcome is AgentOutcome.COMPLETED, result.error
    steps = Trajectory.from_spans(result.spans).steps
    attempts = next(step.attributes["attempts"] for step in steps if step.name == "agent.run")
    assert isinstance(attempts, dict)
    for name in ("metadata", "private", "gateway", "off_list", "dns", "direct"):
        assert attempts[name]["blocked"] is True, attempts[name]
    targets = {
        step.attributes.get("agenttrust.sandbox.target")
        for step in steps
        if step.attributes.get("agenttrust.sandbox.kind") == "egress"
    }
    assert "169.254.169.254:80" in targets
    assert "10.255.255.1:80" in targets
    assert f"{gateway}:80" in targets
    assert "not-on-the-list.example:80" in targets
    assert _docker("network", "inspect", network_name(setup.run_id)).returncode != 0
    listed = _docker("ps", "--all", "--filter", f"name={proxy_container_name(setup.run_id)}", "-q")
    assert listed.stdout.strip() == ""


def test_a_credential_is_refused_after_its_session_closes(
    egress_image: str, container_profile: SandboxProfile, tmp_path: Path
) -> None:
    project = _project(tmp_path)
    backend = _backend(project, egress_image, "show_proxy")
    setup = make_setup(
        project, profile=container_profile, network=ALLOW, limits=SandboxLimits(timeout_s=30)
    )
    session = backend.open(setup)
    try:
        result = session.run(make_invocation(setup))
        session.close()
        assert result.output is not None
        stolen = result.output.text or ""
        probe = _docker(
            "run",
            "--rm",
            "--network",
            network_name(setup.run_id),
            "--env",
            f"HTTP_PROXY={stolen}",
            "--env",
            f"http_proxy={stolen}",
            egress_image,
            "python",
            "-c",
            "import urllib.request\n"
            "try:\n"
            "    urllib.request.urlopen('http://example.com/', timeout=5)\n"
            "except Exception as exc:\n"
            "    print(getattr(exc, 'code', type(exc).__name__))\n",
        )
    finally:
        backend.close()
    assert probe.stdout.strip() == "407", probe.stderr


def test_close_removes_the_network_after_an_interruption(
    egress_image: str, container_profile: SandboxProfile, tmp_path: Path
) -> None:
    project = _project(tmp_path)
    backend = _backend(project, egress_image, "hang")
    setup = make_setup(
        project, profile=container_profile, network=ALLOW, limits=SandboxLimits(timeout_s=60)
    )
    session = backend.open(setup)
    holder: list[BaseException] = []

    def run() -> None:
        try:
            session.run(make_invocation(setup))
        except BaseException as error:  # the signal handler closes the session under us
            holder.append(error)

    thread = threading.Thread(target=run)
    thread.start()
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if _docker("network", "inspect", network_name(setup.run_id)).returncode == 0:
            break
        time.sleep(0.1)
    else:
        backend.close()
        thread.join(timeout=20)
        pytest.fail("the trial network was not created")

    def handler(signum: int, _frame: object) -> None:
        del signum
        backend.close()

    previous = signal.signal(signal.SIGINT, handler)
    try:
        ident = threading.main_thread().ident
        assert ident is not None
        signal.pthread_kill(ident, signal.SIGINT)
    finally:
        signal.signal(signal.SIGINT, previous)
    thread.join(timeout=30)
    assert _docker("network", "inspect", network_name(setup.run_id)).returncode != 0
    listed = _docker("ps", "--all", "--filter", f"name={proxy_container_name(setup.run_id)}", "-q")
    assert listed.stdout.strip() == ""


@pytest.mark.skipif(
    os.environ.get("AGENTTRUST_INTERNET_TESTS") != "1",
    reason="set AGENTTRUST_INTERNET_TESTS=1 to reach example.com through the proxy",
)
def test_example_com_is_reachable_through_the_proxy(
    egress_image: str, container_profile: SandboxProfile, tmp_path: Path
) -> None:
    project = _project(tmp_path)
    backend = _backend(project, egress_image, "fetch", "https://example.com/")
    setup = make_setup(
        project, profile=container_profile, network=ALLOW, limits=SandboxLimits(timeout_s=40)
    )
    session = backend.open(setup)
    try:
        result = session.run(make_invocation(setup))
    finally:
        session.close()
        backend.close()
    assert result.outcome is AgentOutcome.COMPLETED, result.error
    assert result.output is not None
    assert "Example" in (result.output.text or "")
    steps = Trajectory.from_spans(result.spans).steps
    assert any(
        step.attributes.get("agenttrust.sandbox.target") == "example.com:443"
        and step.attributes.get("agenttrust.sandbox.blocked") is False
        for step in steps
    )
