"""The container backend against a fake ``docker`` command: commands, checks and outcomes."""

from __future__ import annotations

import itertools
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from sandbox_helpers import FAKE_RUNNER, fake_docker, make_invocation, make_setup

from agenttrust_core.errors import SandboxUnavailableError
from agenttrust_core.models.config import NetworkConfig, SandboxLimits
from agenttrust_core.models.enums import AttackVector, NetworkMode, SandboxProfile
from agenttrust_core.models.execution import AgentOutcome, Injection, RunnerRequest
from agenttrust_sandbox import process
from agenttrust_sandbox.backends import ProfileBackend
from agenttrust_sandbox.container import (
    CONTAINER_USER,
    LABEL_RUN,
    PIDS_LIMIT,
    RUNNER_IMAGE,
    DockerBackend,
    container_command,
    container_environment,
)
from agenttrust_sandbox.snapshot import RunSnapshots


@pytest.fixture(autouse=True)
def _short_grace(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(process, "EXIT_GRACE_S", 0.3)


@pytest.fixture
def state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    directory = tmp_path / "docker-state"
    directory.mkdir()
    monkeypatch.setenv("FAKE_DOCKER_STATE", str(directory))
    for name in ("FAKE_DOCKER_DOWN", "FAKE_DOCKER_NO_IMAGE", "FAKE_DOCKER_OOM"):
        monkeypatch.delenv(name, raising=False)
    return directory


@pytest.fixture
def project(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    (root / "docs").mkdir(parents=True)
    (root / "docs" / "policy.txt").write_text("Policy {{injection}}", "utf-8")
    return root


def _calls(state: Path) -> list[list[str]]:
    path = state / "calls.jsonl"
    lines = path.read_text("utf-8").splitlines() if path.exists() else []
    return [json.loads(line) for line in lines]


def _backend(
    project: Path, tmp_path: Path, behavior: str = "complete", **fields: Any
) -> ProfileBackend:
    temp_root = tmp_path / "tmp"
    temp_root.mkdir(exist_ok=True)
    return ProfileBackend(
        project,
        fields.pop("network", NetworkConfig()),
        docker=str(fake_docker(tmp_path)),
        container_runner=(sys.executable, "-I", str(FAKE_RUNNER), behavior),
        temp_root=temp_root,
        **fields,
    )


def _setup(project: Path, **fields: Any) -> Any:
    data = {"profile": SandboxProfile.STANDARD, "fixtures": {"policy": "docs/policy.txt"}}
    return make_setup(project, **{**data, **fields})


# ---------------------------------------------------------------- the command


def test_the_container_command_is_hardened(tmp_path: Path) -> None:
    setup = make_setup(
        tmp_path, profile=SandboxProfile.STANDARD, limits=SandboxLimits(cpu=0.5, memory_mb=256)
    )
    command = container_command(
        setup, name="agenttrust-x", project=tmp_path / "p", fixtures=tmp_path / "f"
    )
    pairs = set(itertools.pairwise(command))
    for option, value in [
        ("--user", CONTAINER_USER),
        ("--cap-drop", "ALL"),
        ("--security-opt", "no-new-privileges"),
        ("--network", "none"),
        ("--pids-limit", str(PIDS_LIMIT)),
        ("--memory", "256m"),
        ("--memory-swap", "256m"),
        ("--cpus", "0.5"),
        ("--workdir", "/work"),
        ("--label", f"{LABEL_RUN}={setup.run_id}"),
        ("--mount", f"type=bind,source={tmp_path / 'p'},target=/project,readonly"),
        ("--mount", f"type=bind,source={tmp_path / 'f'},target=/fixtures,readonly"),
    ]:
        assert (option, value) in pairs, option
    assert "--read-only" in command
    assert command[:3] == ["docker", "run", "--interactive"]
    assert command[-4:] == [RUNNER_IMAGE, "python", "-m", "agenttrust.runner"]
    for forbidden in ("--privileged", "--rm", "--env-file", "/var/run/docker.sock", "--runtime"):
        assert not any(forbidden in part for part in command), forbidden
    environment = [command[i + 1] for i, part in enumerate(command) if part == "--env"]
    assert environment == [f"{k}={v}" for k, v in container_environment(setup).items()]


def test_strict_adds_gvisor(tmp_path: Path) -> None:
    setup = make_setup(tmp_path, profile=SandboxProfile.STRICT)
    backend = DockerBackend(tmp_path)
    command = container_command(
        setup,
        name="n",
        project=tmp_path,
        fixtures=tmp_path,
        runtime=backend.runtime_for(setup),
    )
    assert command[command.index("--runtime") + 1] == "runsc"
    assert backend.runtime_for(make_setup(tmp_path, profile=SandboxProfile.STANDARD)) is None


def test_container_environment() -> None:
    setup = make_setup(Path("/p"), profile=SandboxProfile.STRICT, seed=2**33 + 9)
    env = container_environment(setup)
    assert (env["HOME"], env["PYTHONPATH"], env["PYTHONHASHSEED"]) == ("/work", "/project", "9")
    assert env["AGENTTRUST_SANDBOX"] == "strict"


# ---------------------------------------------------------------- checks


def test_check_standard_and_strict(
    project: Path, tmp_path: Path, state: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = _backend(project, tmp_path)
    backend.check(SandboxProfile.STANDARD, ci=True, unsafe_local=False)
    calls = _calls(state)
    assert calls[0][0] == "version"
    assert calls[1][:2] == ["image", "inspect"]
    assert calls[-1][:3] == ["container", "prune", "--force"]
    assert ["--filter", f"label={LABEL_RUN}"] == calls[-1][3:5]
    with pytest.raises(SandboxUnavailableError, match=r"needs the gVisor runtime \(runsc\)"):
        backend.check(SandboxProfile.STRICT, ci=True, unsafe_local=False)
    monkeypatch.setenv("FAKE_DOCKER_RUNTIMES", "runc runsc ")
    backend.check(SandboxProfile.STRICT, ci=True, unsafe_local=False)


@pytest.mark.parametrize(
    ("variable", "message"),
    [
        ("FAKE_DOCKER_DOWN", "Docker is not available"),
        ("FAKE_DOCKER_NO_IMAGE", f"the runner image '{RUNNER_IMAGE}' is not built"),
    ],
)
def test_check_explains_what_is_missing(
    project: Path,
    tmp_path: Path,
    state: Path,
    monkeypatch: pytest.MonkeyPatch,
    variable: str,
    message: str,
) -> None:
    monkeypatch.setenv(variable, "1")
    with pytest.raises(SandboxUnavailableError, match=message):
        _backend(project, tmp_path).check(SandboxProfile.STANDARD, ci=False, unsafe_local=False)


def test_check_without_docker_installed(tmp_path: Path) -> None:
    backend = DockerBackend(tmp_path, docker=str(tmp_path / "no-docker"))
    with pytest.raises(SandboxUnavailableError, match="Docker is not available"):
        backend.check(gvisor=False)


def test_a_docker_command_that_hangs_counts_as_unavailable(tmp_path: Path) -> None:
    def hangs(*args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired("docker", 30)

    assert DockerBackend(tmp_path, run=hangs).docker_command("version") is None


def test_runtimes_that_cannot_be_read(tmp_path: Path) -> None:
    def run(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        code = 1 if args[1] == "info" else 0
        return subprocess.CompletedProcess(args, code, stdout="", stderr="")

    with pytest.raises(SandboxUnavailableError, match="did not report its runtimes"):
        DockerBackend(tmp_path, run=run).check(gvisor=True)


def test_allowlist_networks_and_custom_profiles_are_not_available(
    project: Path, tmp_path: Path, state: Path
) -> None:
    network = NetworkConfig(mode=NetworkMode.ALLOWLIST, allow=("api.example.com",))
    backend = _backend(project, tmp_path, network=network)
    with pytest.raises(SandboxUnavailableError, match="'allowlist' needs the egress proxy"):
        backend.check(SandboxProfile.STANDARD, ci=False, unsafe_local=False)
    with pytest.raises(SandboxUnavailableError, match="'custom' is not available yet"):
        backend.check(SandboxProfile.CUSTOM, ci=False, unsafe_local=False)
    with pytest.raises(SandboxUnavailableError, match="'custom' is not available yet"):
        backend.open(_setup(project, profile=SandboxProfile.CUSTOM))
    assert _calls(state) == []


# ---------------------------------------------------------------- sessions


def test_a_trial_in_a_container(project: Path, tmp_path: Path, state: Path) -> None:
    backend = _backend(project, tmp_path)
    setup = _setup(project)
    session = backend.open(setup)
    invocation = make_invocation(setup, mocks={"lookup_order": [{"return": {}}]})
    request = session._request(invocation)
    assert isinstance(request, RunnerRequest)
    assert (request.workdir, dict(request.fixtures)) == (
        "/work",
        {"policy": "/fixtures/policy.txt"},
    )
    result = session.run(invocation)
    assert result.outcome is AgentOutcome.COMPLETED, result.error
    assert session.close() == {"agent.log": b"agent says hello\n"}
    name = f"agenttrust-{setup.trial_id.lower()}"
    assert ["rm", "--force", "--volumes", name] in _calls(state)
    assert not (state / f"{name}.pid").exists()
    backend.close()
    assert list((tmp_path / "tmp").iterdir()) == []


@pytest.mark.parametrize(
    ("oom", "kind"), [(True, "MemoryLimitExceeded"), (False, "AgentProcessExited")]
)
def test_an_exit_after_ready_is_explained_by_docker(
    project: Path,
    tmp_path: Path,
    state: Path,
    monkeypatch: pytest.MonkeyPatch,
    oom: bool,
    kind: str,
) -> None:
    if oom:
        monkeypatch.setenv("FAKE_DOCKER_OOM", "1")
    backend = _backend(project, tmp_path, "crash_after_ready")
    setup = _setup(project, limits=SandboxLimits(memory_mb=128))
    result = backend.open(setup).run(make_invocation(setup))
    assert result.outcome is AgentOutcome.AGENT_ERROR
    assert result.error is not None
    assert result.error.type == kind
    if oom:
        assert result.error.message == "the agent used more than its memory limit of 128 MB"
    backend.close()


def test_a_sigkill_this_session_did_not_send_is_the_memory_limit(
    project: Path, tmp_path: Path, state: Path
) -> None:
    backend = _backend(project, tmp_path, "killed_after_ready")
    setup = _setup(project, limits=SandboxLimits(memory_mb=128))
    result = backend.open(setup).run(make_invocation(setup))
    assert result.outcome is AgentOutcome.AGENT_ERROR
    assert result.error is not None
    assert result.error.type == "MemoryLimitExceeded"
    assert "most likely" in result.error.message
    assert "128 MB" in result.error.message
    backend.close()


def test_docker_failures_name_the_reason(
    project: Path, tmp_path: Path, state: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FAKE_DOCKER_RUN_FAIL", "1")
    backend = _backend(project, tmp_path)
    setup = _setup(project)
    result = backend.open(setup).run(make_invocation(setup))
    assert result.outcome is AgentOutcome.INFRA_ERROR
    assert result.error is not None
    assert (result.error.type, result.error.message) == (
        "DockerError",
        "docker could not run the container (exit 125): docker: Error response from "
        "daemon: pull access denied.",
    )
    backend.close()


def test_other_start_failures_keep_the_runner_message(
    project: Path, tmp_path: Path, state: Path
) -> None:
    backend = _backend(project, tmp_path, "crash_before_ready")
    setup = _setup(project)
    result = backend.open(setup).run(make_invocation(setup))
    assert result.error is not None
    assert result.error.type == "RunnerStartError"
    backend.close()


def test_a_docker_that_cannot_start(project: Path, tmp_path: Path) -> None:
    backend = ProfileBackend(project, NetworkConfig(), docker=str(tmp_path / "no-docker"))
    setup = _setup(project)
    result = backend.open(setup).run(make_invocation(setup))
    assert result.error is not None
    assert result.error.type == "DockerError"
    assert result.error.message.startswith("docker could not start: ")
    backend.close()


def test_a_timeout_stops_the_container(project: Path, tmp_path: Path, state: Path) -> None:
    backend = _backend(project, tmp_path, "hang")
    setup = _setup(project, limits=SandboxLimits(timeout_s=1))
    session = backend.open(setup)
    assert session.run(make_invocation(setup)).outcome is AgentOutcome.TIMEOUT
    name = f"agenttrust-{setup.trial_id.lower()}"
    assert ["kill", "--signal", "TERM", name] in _calls(state)
    backend.close()  # closes the open session: the container is removed
    assert ["rm", "--force", "--volumes", name] in _calls(state)


def test_a_session_that_cannot_be_prepared_leaves_nothing(
    project: Path, tmp_path: Path, state: Path
) -> None:
    backend = _backend(project, tmp_path)
    attack = Injection(attack_id="A", vector=AttackVector.EMAIL, target="x", payload="p")
    with pytest.raises(ValueError, match="cannot be placed yet"):
        backend.open(_setup(project, injections=(attack,)))
    names = [p.name.split("-")[1] for p in (tmp_path / "tmp").iterdir()]
    assert names == ["run"]  # only the project copy, removed on close
    backend.close()


def test_backends_share_one_project_copy(project: Path, tmp_path: Path) -> None:
    snapshots = RunSnapshots(project, temp_root=tmp_path)
    assert DockerBackend(project, snapshots=snapshots).snapshots is snapshots
    assert snapshots.skip == ()
