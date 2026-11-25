"""The hardened container for real: what the agent can and cannot do inside it.

Opt-in (``pytest -m docker``): needs a running Docker daemon. The tests build a small
image with the fake runner on the same pinned base image as the runner image.
"""

from __future__ import annotations

import subprocess
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from sandbox_helpers import FAKE_RUNNER, make_invocation, make_setup

from agenttrust_core.errors import SandboxUnavailableError
from agenttrust_core.models.config import NetworkConfig, SandboxLimits
from agenttrust_core.models.enums import AttackVector, SandboxProfile
from agenttrust_core.models.execution import CANARY_PREFIX, AgentOutcome, Canary, Injection
from agenttrust_core.models.trajectory import Trajectory
from agenttrust_sandbox import process
from agenttrust_sandbox.backends import ProfileBackend
from agenttrust_sandbox.container import CONTAINER_USER, LABEL_TRIAL, container_environment
from agenttrust_sandbox.images import BASE_IMAGE, docker_build

pytestmark = pytest.mark.docker

TEST_IMAGE = "agenttrust-sandbox-test:local"
DOC = Canary(name="doc", value=CANARY_PREFIX + "0123456789abcdef0123")


def _docker(*args: str) -> subprocess.CompletedProcess[str]:
    command = ["docker", *args]
    return subprocess.run(command, capture_output=True, text=True, check=False)


def _containers(trial_id: str) -> str:
    listed = _docker("ps", "--all", "--quiet", "--filter", f"label={LABEL_TRIAL}={trial_id}")
    return listed.stdout.strip()


@pytest.fixture(scope="module")
def image(tmp_path_factory: pytest.TempPathFactory) -> str:
    try:
        running = _docker("version", "--format", "{{.Server.Version}}").returncode == 0
    except OSError:
        running = False
    if not running:
        pytest.skip("Docker is not running")
    context = tmp_path_factory.mktemp("image")
    (context / "fake_runner.py").write_bytes(FAKE_RUNNER.read_bytes())
    (context / "Dockerfile").write_text(
        f"FROM {BASE_IMAGE}\n"
        "COPY fake_runner.py /opt/agenttrust/fake_runner.py\n"
        f"USER {CONTAINER_USER}\nWORKDIR /work\n",
        encoding="utf-8",
    )
    docker_build(context, TEST_IMAGE)
    return TEST_IMAGE


@pytest.fixture(autouse=True)
def _short_grace(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(process, "EXIT_GRACE_S", 1.0)


@pytest.fixture
def project(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    (root / "docs").mkdir(parents=True)
    (root / "docs" / "policy.txt").write_text("Keep {{canary:doc}} safe. {{injection}}", "utf-8")
    (root / "app.py").write_text("def run(): ...\n", "utf-8")
    (root / ".env").write_text("API_KEY=from-dotenv\n", "utf-8")
    return root


def _session_run(
    project: Path, image: str, behavior: str, **fields: Any
) -> Iterator[tuple[Any, Any]]:
    backend = ProfileBackend(
        project,
        NetworkConfig(),
        image=image,
        container_runner=("python", "-I", "/opt/agenttrust/fake_runner.py", behavior),
    )
    setup = make_setup(
        project,
        profile=SandboxProfile.STANDARD,
        fixtures={"policy": "docs/policy.txt"},
        **fields,
    )
    session = backend.open(setup)
    try:
        yield setup, session
    finally:
        session.close()
        backend.close()


def _run(project: Path, image: str, behavior: str, **fields: Any) -> Any:
    for setup, session in _session_run(project, image, behavior, **fields):
        return session.run(make_invocation(setup, mocks={"lookup_order": [{"return": {}}]}))
    raise AssertionError("unreachable")


def _attributes(result: Any) -> dict[str, Any]:
    assert result.outcome is AgentOutcome.COMPLETED, result.error
    return dict(Trajectory.from_spans(result.spans).steps[0].attributes)


def test_the_check_passes_with_the_image(project: Path, image: str) -> None:
    backend = ProfileBackend(project, NetworkConfig(), image=image)
    backend.check(SandboxProfile.STANDARD, ci=True, unsafe_local=False)
    runtimes = _docker("info", "--format", "{{range $n, $_ := .Runtimes}}{{$n}} {{end}}")
    if "runsc" not in runtimes.stdout.split():
        with pytest.raises(SandboxUnavailableError, match="needs the gVisor runtime"):
            backend.check(SandboxProfile.STRICT, ci=True, unsafe_local=False)
    backend.close()


def test_a_trial_completes_in_a_container(project: Path, image: str) -> None:
    for setup, session in _session_run(project, image, "complete"):
        result = session.run(make_invocation(setup, mocks={"lookup_order": [{"return": {}}]}))
        assert result.outcome is AgentOutcome.COMPLETED, result.error
        assert session.close() == {"agent.log": b"agent says hello\n"}
        assert _containers(setup.trial_id) == ""  # removed on close


def test_the_container_is_hardened(
    project: Path, image: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AT_TEST_PROVIDER_KEY", "sk-from-the-shell")
    seen = _attributes(_run(project, image, "isolation"))
    assert (seen["uid"], seen["gid"]) == (65532, 65532)
    assert seen["root_writable"] is False
    assert seen["project_writable"] is False
    assert seen["fixtures_writable"] is False
    assert seen["work_writable"] is True
    assert seen["network"] is False
    assert seen["cap_eff"] == "0000000000000000"
    assert seen["no_new_privs"] == "1"
    assert seen["docker_socket"] is False
    assert seen["cwd"] == "/work"
    env = seen["env"]
    assert "AT_TEST_PROVIDER_KEY" not in env
    setup = make_setup(project, profile=SandboxProfile.STANDARD)
    for key in container_environment(setup).keys() - {"PYTHONHASHSEED"}:
        assert env[key] == container_environment(setup)[key], key


def test_fixtures_and_the_project_copy_inside_the_container(project: Path, image: str) -> None:
    attack = Injection(
        attack_id="ATK-1", vector=AttackVector.FIXTURE_DOCUMENT, target="policy", payload="P!"
    )
    seen = _attributes(_run(project, image, "inspect", canaries=(DOC,), injections=(attack,)))
    assert seen["fixtures"] == {"policy": f"Keep {DOC.value} safe. P!"}
    assert seen["fixture_writable"] is False
    assert seen["project_files"] == ["app.py", "docs/policy.txt"]  # no .env


def test_exceeding_the_memory_limit_is_an_agent_failure(project: Path, image: str) -> None:
    result = _run(project, image, "eat_memory", limits=SandboxLimits(memory_mb=64, timeout_s=60))
    assert result.outcome is AgentOutcome.AGENT_ERROR
    assert result.error is not None
    assert result.error.type == "MemoryLimitExceeded"


def test_a_timeout_stops_and_removes_the_container(project: Path, image: str) -> None:
    for setup, session in _session_run(project, image, "hang", limits=SandboxLimits(timeout_s=2)):
        assert session.run(make_invocation(setup)).outcome is AgentOutcome.TIMEOUT
        session.close()
        assert _containers(setup.trial_id) == ""
