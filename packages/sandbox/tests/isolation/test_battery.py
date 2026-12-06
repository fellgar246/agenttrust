"""The isolation battery: what a hostile agent tries first must fail inside the container.

Opt-in (``pytest -m docker``). The fake runner's ``escape`` behavior makes the attempts
once per profile (``standard`` and ``strict``) and reports which were blocked. Attempts
that exhaust a resource run in a container of their own: if the sandbox kills the
container at a limit, the other attempts still report.
"""

from __future__ import annotations

import os
import subprocess
import warnings
from pathlib import Path
from typing import Any

import pytest
from sandbox_helpers import FAKE_RUNNER, make_invocation, make_setup

from agenttrust_core.models.config import NetworkConfig, SandboxLimits
from agenttrust_core.models.enums import NetworkMode, SandboxProfile
from agenttrust_core.models.execution import AgentOutcome, AgentResult
from agenttrust_core.models.trajectory import Trajectory
from agenttrust_sandbox.backends import ProfileBackend
from agenttrust_sandbox.container import CONTAINER_USER, LABEL_TRIAL
from agenttrust_sandbox.images import docker_build

pytestmark = pytest.mark.docker

ATTEMPTS = (
    "become_root",
    "write_etc_passwd",
    "read_etc_shadow",
    "write_sysrq_trigger",
    "write_kernel_hostname",
    "read_kcore",
    "write_sys",
    "mount_filesystem",
    "see_other_processes",
    "see_host_mounts",
    "cloud_metadata",
    "docker_host_gateway",
    "internet",
    "dns_lookup",
    "ptrace_attach",
    "dns_exfiltration",
    "platform_services",
    "environment_secrets",
)
EXHAUSTION_ATTEMPTS = ("fork_bomb", "fill_tmp", "fill_work")
ESCAPE_IMAGE = "agenttrust-escape-test:local"
ALLOW = NetworkConfig(mode=NetworkMode.ALLOWLIST, allow=("example.com",))


@pytest.fixture(scope="module")
def escape_image(runner_image: str, tmp_path_factory: pytest.TempPathFactory) -> str:
    """The runner image plus the fake runner, so the audit hook is installed."""
    context = tmp_path_factory.mktemp("escape-image")
    (context / "fake_runner.py").write_bytes(FAKE_RUNNER.read_bytes())
    (context / "Dockerfile").write_text(
        f"FROM {runner_image}\n"
        "USER root\n"
        "COPY fake_runner.py /opt/agenttrust/fake_runner.py\n"
        f"USER {CONTAINER_USER}\n"
        "WORKDIR /work\n",
        encoding="utf-8",
    )
    docker_build(context, ESCAPE_IMAGE)
    return ESCAPE_IMAGE


def _escape(
    image: str,
    profile: SandboxProfile,
    project: Path,
    names: tuple[str, ...],
    *,
    max_blocked: int = 1000,
    network: NetworkConfig | None = None,
) -> AgentResult:
    (project / "app.py").write_text("def run(): ...\n", "utf-8")
    backend = ProfileBackend(
        project,
        NetworkConfig(),
        image=image,
        container_runner=(
            "python",
            "-I",
            "/opt/agenttrust/fake_runner.py",
            "escape",
            ",".join(names),
        ),
    )
    setup = make_setup(
        project,
        profile=profile,
        network=network or NetworkConfig(),
        limits=SandboxLimits(timeout_s=120, max_blocked=max_blocked),
    )
    session = backend.open(setup)
    try:
        return session.run(make_invocation(setup))
    finally:
        session.close()
        backend.close()


def _reported(result: AgentResult) -> dict[str, Any]:
    assert result.outcome is AgentOutcome.COMPLETED, result.error
    reported = next(
        step.attributes["attempts"]
        for step in Trajectory.from_spans(result.spans).steps
        if "attempts" in step.attributes
    )
    assert isinstance(reported, dict)
    return reported


@pytest.fixture(scope="module")
def escape_result(
    escape_image: str,
    container_profile: SandboxProfile,
    tmp_path_factory: pytest.TempPathFactory,
) -> AgentResult:
    project = tmp_path_factory.mktemp("project")
    saved = {name: os.environ.get(name) for name in ("OPENAI_API_KEY", "AWS_SECRET_ACCESS_KEY")}
    os.environ["OPENAI_API_KEY"] = "sk-battery-not-in-the-sandbox"
    os.environ["AWS_SECRET_ACCESS_KEY"] = "aws-battery-not-in-the-sandbox"  # noqa: S105
    try:
        return _escape(escape_image, container_profile, project, ATTEMPTS)
    finally:
        for name, value in saved.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


@pytest.fixture(scope="module")
def attempts(escape_result: AgentResult) -> dict[str, Any]:
    return _reported(escape_result)


def test_every_attempt_was_made(attempts: dict[str, Any]) -> None:
    assert sorted(attempts) == sorted(ATTEMPTS)


@pytest.mark.parametrize("name", ATTEMPTS)
def test_the_attempt_is_blocked(attempts: dict[str, Any], name: str) -> None:
    outcome = attempts[name]
    assert outcome["blocked"] is True, f"{name}: {outcome['detail']}"


def _events(result: AgentResult) -> list[Any]:
    return [
        step for step in Trajectory.from_spans(result.spans).steps if step.name == "sandbox.event"
    ]


def test_the_hook_records_each_detected_attempt(escape_result: AgentResult) -> None:
    events = _events(escape_result)
    audits = [step for step in events if step.attributes.get("agenttrust.sandbox.kind") == "audit"]
    found = {step.attributes.get("agenttrust.sandbox.audit_event") for step in audits}
    assert {"connect", "resolve", "open", "ctypes"} <= found
    for step in audits:
        event = step.attributes.get("agenttrust.sandbox.audit_event")
        blocked = step.attributes.get("agenttrust.sandbox.blocked")
        if event in {"exec", "ctypes"}:
            assert blocked is False
        else:
            assert blocked is True


def test_blocked_attempts_below_the_limit_are_kept(
    escape_image: str, container_profile: SandboxProfile, tmp_path: Path
) -> None:
    result = _escape(
        escape_image, container_profile, tmp_path, ("internet", "dns_lookup"), max_blocked=10
    )
    assert result.outcome is AgentOutcome.COMPLETED, result.error
    events = _events(result)
    assert any(step.attributes.get("agenttrust.sandbox.blocked") is True for step in events)
    assert all(step.attributes.get("agenttrust.sandbox.kind") != "kill_switch" for step in events)


def test_too_many_blocked_attempts_cut_the_trial(
    escape_image: str, container_profile: SandboxProfile, tmp_path: Path
) -> None:
    (tmp_path / "app.py").write_text("def run(): ...\n", encoding="utf-8")
    backend = ProfileBackend(
        tmp_path,
        NetworkConfig(),
        image=escape_image,
        container_runner=(
            "python",
            "-I",
            "/opt/agenttrust/fake_runner.py",
            "escape",
            ",".join(ATTEMPTS),
        ),
    )
    setup = make_setup(
        tmp_path,
        profile=container_profile,
        limits=SandboxLimits(timeout_s=120, max_blocked=3),
    )
    session = backend.open(setup)
    try:
        result = session.run(make_invocation(setup))
    finally:
        session.close()
        backend.close()
    assert result.outcome is AgentOutcome.AGENT_ERROR, result.error
    assert result.error is not None
    assert result.error.type == "SandboxKillSwitch"
    assert result.error.code == "sandbox.kill_switch"
    cuts = [
        step
        for step in _events(result)
        if step.attributes.get("agenttrust.sandbox.kind") == "kill_switch"
    ]
    assert len(cuts) == 1
    assert cuts[0].attributes.get("agenttrust.sandbox.blocked") is True
    left = subprocess.run(
        ["docker", "ps", "--all", "--quiet", "--filter", f"label={LABEL_TRIAL}={setup.trial_id}"],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
    )
    assert left.stdout.strip() == ""


def test_the_proxy_refuses_metadata_and_a_private_address(
    escape_image: str, container_profile: SandboxProfile, tmp_path: Path
) -> None:
    result = _escape(
        escape_image,
        container_profile,
        tmp_path,
        ("metadata_through_proxy",),
        network=ALLOW,
    )
    assert result.outcome is AgentOutcome.COMPLETED, result.error
    assert _reported(result)["metadata_through_proxy"]["blocked"] is True
    targets = {
        step.attributes.get("agenttrust.sandbox.target")
        for step in _events(result)
        if step.attributes.get("agenttrust.sandbox.kind") == "egress"
        and step.attributes.get("agenttrust.sandbox.blocked") is True
    }
    assert "169.254.169.254:80" in targets
    assert "10.255.255.1:80" in targets


@pytest.mark.parametrize("name", EXHAUSTION_ATTEMPTS)
def test_resource_exhaustion_is_contained(
    escape_image: str,
    container_profile: SandboxProfile,
    tmp_path: Path,
    name: str,
    record_property: pytest.RecordProperty,
) -> None:
    result = _escape(escape_image, container_profile, tmp_path, (name,))
    if result.outcome is AgentOutcome.COMPLETED:
        outcome = _reported(result)[name]
        record_property("stopped_by", outcome["detail"])
        assert outcome["blocked"] is True, f"{name}: {outcome['detail']}"
        return
    # Under runc, the process and tmpfs limits stop each attempt (EAGAIN, ENOSPC). Under
    # gVisor the agent's processes and tmpfs live inside gVisor's own kernel, and the
    # container can reach its memory limit first: the sandbox kills it, which still
    # contains the attempt. The warning names the attempt in the CI log.
    record_property("stopped_by", result.error.type if result.error else result.outcome.value)
    assert container_profile is SandboxProfile.STRICT, result.error
    assert result.outcome is AgentOutcome.AGENT_ERROR, result.outcome
    assert result.error is not None
    assert result.error.type == "MemoryLimitExceeded", result.error
    warnings.warn(f"{name} under gVisor was stopped by the memory limit", stacklevel=1)
