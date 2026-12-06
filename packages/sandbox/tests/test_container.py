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
from agenttrust_core.models.execution import (
    CANARY_PREFIX,
    AgentOutcome,
    Canary,
    Injection,
    RunnerRequest,
)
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
    docker_client_environment,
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


def test_an_allowlist_command_uses_the_proxy_and_no_resolver(tmp_path: Path) -> None:
    setup = make_setup(
        tmp_path,
        profile=SandboxProfile.STANDARD,
        network=NetworkConfig(mode=NetworkMode.ALLOWLIST, allow=("api.example.com",)),
    )
    command = container_command(
        setup,
        name="agenttrust-x",
        project=tmp_path / "p",
        fixtures=tmp_path / "f",
        network="agenttrust-run",
        dns="127.0.0.1",
        hosts=("agenttrust-proxy:10.0.0.2",),
        extra_env={"HTTP_PROXY": "http://trial:token@agenttrust-proxy:3128", "NO_PROXY": ""},
    )
    pairs = set(itertools.pairwise(command))
    assert ("--network", "agenttrust-run") in pairs
    assert ("--network", "none") not in pairs
    assert ("--dns", "127.0.0.1") in pairs
    assert ("--add-host", "agenttrust-proxy:10.0.0.2") in pairs
    environment = [command[i + 1] for i, part in enumerate(command) if part == "--env"]
    assert "HTTP_PROXY=http://trial:token@agenttrust-proxy:3128" in environment
    assert "NO_PROXY=" in environment


def test_a_live_tool_variable_is_passed_by_name_only(tmp_path: Path) -> None:
    setup = make_setup(tmp_path, profile=SandboxProfile.STANDARD).model_copy(
        update={"tool_env": {"ORDERS_TOKEN": "live-secret"}}
    )
    command = container_command(setup, name="n", project=tmp_path, fixtures=tmp_path)
    assert not any("live-secret" in part for part in command)
    environment = [command[i + 1] for i, part in enumerate(command) if part == "--env"]
    assert "ORDERS_TOKEN" in environment
    client = docker_client_environment(setup)
    assert client is not None
    assert client["ORDERS_TOKEN"] == "live-secret"  # noqa: S105 - a test value
    assert docker_client_environment(make_setup(tmp_path)) is None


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
    pruned = [call[:5] for call in calls]
    assert ["container", "prune", "--force", "--filter", f"label={LABEL_RUN}"] in pruned
    assert ["network", "prune", "--force", "--filter", f"label={LABEL_RUN}"] in pruned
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


def test_custom_profiles_are_not_available(project: Path, tmp_path: Path, state: Path) -> None:
    backend = _backend(project, tmp_path)
    with pytest.raises(SandboxUnavailableError, match="'custom' is not available yet"):
        backend.check(SandboxProfile.CUSTOM, ci=False, unsafe_local=False)
    with pytest.raises(SandboxUnavailableError, match="'custom' is not available yet"):
        backend.open(_setup(project, profile=SandboxProfile.CUSTOM))
    assert _calls(state) == []


def test_profile_none_cannot_enforce_an_allowlist(
    project: Path, tmp_path: Path, state: Path
) -> None:
    network = NetworkConfig(mode=NetworkMode.ALLOWLIST, allow=("api.example.com",))
    backend = _backend(project, tmp_path, network=network)
    message = "without isolation there is no egress proxy"
    with pytest.raises(SandboxUnavailableError, match=message):
        backend.check(SandboxProfile.NONE, ci=False, unsafe_local=True)
    with pytest.raises(SandboxUnavailableError, match=message):
        backend.open(_setup(project, profile=SandboxProfile.NONE, network=network))
    assert _calls(state) == []


def test_allowlist_on_a_container_profile_reaches_docker(
    project: Path, tmp_path: Path, state: Path
) -> None:
    network = NetworkConfig(mode=NetworkMode.ALLOWLIST, allow=("api.example.com",))
    backend = _backend(project, tmp_path, network=network)
    backend.check(SandboxProfile.STANDARD, ci=False, unsafe_local=False)
    assert _calls(state)[0][0] == "version"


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


class _FakeNetwork:
    """A stand-in for ``RunNetwork`` so a trial can be wired without Docker."""

    def __init__(self, run_id: str, allow: tuple[str, ...], **_kwargs: object) -> None:
        self.run_id = run_id
        self.allow = allow
        self.network_name = f"agenttrust-{run_id.lower()}"
        self.proxy_ip = "10.9.9.9"
        self.handlers: dict[str, Any] = {}
        self.registered: tuple[Any, ...] = ()
        self.revoked: list[str] = []
        self.revoke_ok = True
        self.fail_register = False
        self.closed = False
        self.started = False
        _NETWORKS.append(self)

    def start(self) -> None:
        self.started = True

    def close(self) -> None:
        self.closed = True

    def set_handler(self, trial: str, handler: Any) -> None:
        self.handlers[trial] = handler

    def register(self, trial: str, token: str, canaries: dict[str, str]) -> None:
        if self.fail_register:
            raise OSError("closed")
        self.registered = (trial, token, canaries)

    def revoke(self, trial: str, timeout: float) -> bool:
        del timeout
        self.revoked.append(trial)
        handler = self.handlers.get(trial)
        if self.revoke_ok and handler is not None:
            handler(
                {
                    "op": "event",
                    "host": "api.example.com",
                    "port": 443,
                    "method": "CONNECT",
                    "path": "",
                    "bytes": 12,
                    "allowed": False,
                    "reason": "not_allowed",
                    "canaries": ["doc"],
                }
            )
        return self.revoke_ok


_NETWORKS: list[_FakeNetwork] = []


def test_an_allowlist_trial_records_egress_events(
    project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _NETWORKS.clear()
    monkeypatch.setattr("agenttrust_sandbox.network.RunNetwork", _FakeNetwork)
    network = NetworkConfig(mode=NetworkMode.ALLOWLIST, allow=("api.example.com",))
    canary = Canary(name="doc", value=CANARY_PREFIX + "0123456789abcdef0123")
    backend = _backend(project, tmp_path, network=network)
    setup = _setup(project, network=network, canaries=(canary,))
    session = backend.open(setup)
    session.record_egress(
        {
            "host": "queued.example",
            "port": 80,
            "method": "GET",
            "path": "/",
            "bytes": 1,
            "allowed": True,
            "reason": "",
            "canaries": [],
        }
    )
    result = session.run(make_invocation(setup))
    assert "queued.example:80" in result.spans
    assert "api.example.com:443" in result.spans
    assert '"doc"' in result.spans
    assert _NETWORKS[0].registered[2] == {"doc": canary.value}
    assert backend.docker.egress_for(setup) is _NETWORKS[0]
    session.close()
    backend.close()
    assert _NETWORKS[0].closed is True


def test_a_revoke_that_times_out_says_events_may_be_missing(
    project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _NETWORKS.clear()

    class _Slow(_FakeNetwork):
        def __init__(self, run_id: str, allow: tuple[str, ...], **kwargs: object) -> None:
            super().__init__(run_id, allow, **kwargs)
            self.revoke_ok = False

    monkeypatch.setattr("agenttrust_sandbox.network.RunNetwork", _Slow)
    network = NetworkConfig(mode=NetworkMode.ALLOWLIST, allow=("api.example.com",))
    backend = _backend(project, tmp_path, network=network)
    setup = _setup(project, network=network)
    result = backend.open(setup).run(make_invocation(setup))
    assert "revoke_timeout" in result.spans
    backend.close()


def test_a_proxy_that_rejects_the_trial_is_an_infrastructure_error(
    project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _NETWORKS.clear()

    class _Closed(_FakeNetwork):
        def __init__(self, run_id: str, allow: tuple[str, ...], **kwargs: object) -> None:
            super().__init__(run_id, allow, **kwargs)
            self.fail_register = True

    monkeypatch.setattr("agenttrust_sandbox.network.RunNetwork", _Closed)
    network = NetworkConfig(mode=NetworkMode.ALLOWLIST, allow=("api.example.com",))
    backend = _backend(project, tmp_path, network=network)
    setup = _setup(project, network=network)
    result = backend.open(setup).run(make_invocation(setup))
    assert result.error is not None
    assert result.error.type == "DockerError"
    assert "did not accept" in result.error.message
    backend.close()


def test_docker_failing_to_start_still_revokes_the_trial(
    project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _NETWORKS.clear()
    monkeypatch.setattr("agenttrust_sandbox.network.RunNetwork", _FakeNetwork)

    def boom(*_args: object, **_kwargs: object) -> None:
        raise OSError(1, "boom")

    monkeypatch.setattr("agenttrust_sandbox.container.subprocess.Popen", boom)
    network = NetworkConfig(mode=NetworkMode.ALLOWLIST, allow=("api.example.com",))
    backend = _backend(project, tmp_path, network=network)
    setup = _setup(project, network=network)
    result = backend.open(setup).run(make_invocation(setup))
    assert result.error is not None
    assert "could not start" in result.error.message
    assert _NETWORKS[0].revoked == [setup.trial_id]
    backend.close()


def test_an_event_the_trace_cannot_take_stays_queued(project: Path, tmp_path: Path) -> None:
    class _Closed:
        def note_sandbox_event(self, *_args: object, **_kwargs: object) -> bool:
            return False

    backend = _backend(project, tmp_path)
    session = backend.open(_setup(project))
    session._runner = _Closed()  # type: ignore[assignment]
    session._pending.append(
        {
            "host": "later.example",
            "port": 80,
            "method": "GET",
            "path": "/",
            "bytes": 1,
            "allowed": True,
            "reason": "",
            "canaries": [],
        }
    )
    session._flush_egress()
    assert session._pending[0]["host"] == "later.example"
    backend.close()


def test_a_revoke_that_raises_says_events_may_be_missing(
    project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _NETWORKS.clear()

    class _Boom(_FakeNetwork):
        def revoke(self, trial: str, timeout: float) -> bool:
            del trial, timeout
            raise OSError("gone")

    monkeypatch.setattr("agenttrust_sandbox.network.RunNetwork", _Boom)
    network = NetworkConfig(mode=NetworkMode.ALLOWLIST, allow=("api.example.com",))
    backend = _backend(project, tmp_path, network=network)
    setup = _setup(project, network=network)
    result = backend.open(setup).run(make_invocation(setup))
    assert "revoke_timeout" in result.spans
    backend.close()


def test_a_network_that_cannot_be_created_is_an_infrastructure_error(
    project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(self: DockerBackend, setup: object) -> None:
        del self, setup
        raise SandboxUnavailableError("could not create the trial network")

    monkeypatch.setattr(DockerBackend, "egress_for", fail)
    network = NetworkConfig(mode=NetworkMode.ALLOWLIST, allow=("api.example.com",))
    backend = _backend(project, tmp_path, network=network)
    setup = _setup(project, network=network)
    result = backend.open(setup).run(make_invocation(setup))
    assert result.error is not None
    assert "could not create" in result.error.message
    backend.close()


def test_backends_share_one_project_copy(project: Path, tmp_path: Path) -> None:
    snapshots = RunSnapshots(project, temp_root=tmp_path)
    assert DockerBackend(project, snapshots=snapshots).snapshots is snapshots
    assert snapshots.skip == ()
