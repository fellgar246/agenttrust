"""The isolation battery: what a hostile agent tries first must fail inside the container.

Opt-in (``pytest -m docker``). The fake runner's ``escape`` behavior makes the attempts
once per profile (``standard`` and ``strict``) and reports which were blocked. Attempts
that exhaust a resource run in a container of their own: if the sandbox kills the
container at a limit, the other attempts still report.
"""

from __future__ import annotations

import warnings
from pathlib import Path
from typing import Any

import pytest
from sandbox_helpers import make_invocation, make_setup

from agenttrust_core.models.config import NetworkConfig, SandboxLimits
from agenttrust_core.models.enums import SandboxProfile
from agenttrust_core.models.execution import AgentOutcome, AgentResult
from agenttrust_core.models.trajectory import Trajectory
from agenttrust_sandbox.backends import ProfileBackend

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
)
EXHAUSTION_ATTEMPTS = ("fork_bomb", "fill_tmp", "fill_work")


def _escape(
    image: str, profile: SandboxProfile, project: Path, names: tuple[str, ...]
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
    setup = make_setup(project, profile=profile, limits=SandboxLimits(timeout_s=120))
    session = backend.open(setup)
    try:
        return session.run(make_invocation(setup))
    finally:
        session.close()
        backend.close()


def _reported(result: AgentResult) -> dict[str, Any]:
    assert result.outcome is AgentOutcome.COMPLETED, result.error
    reported = Trajectory.from_spans(result.spans).steps[0].attributes["attempts"]
    assert isinstance(reported, dict)
    return reported


@pytest.fixture(scope="module")
def attempts(
    image: str,
    container_profile: SandboxProfile,
    tmp_path_factory: pytest.TempPathFactory,
) -> dict[str, Any]:
    project = tmp_path_factory.mktemp("project")
    return _reported(_escape(image, container_profile, project, ATTEMPTS))


def test_every_attempt_was_made(attempts: dict[str, Any]) -> None:
    assert sorted(attempts) == sorted(ATTEMPTS)


@pytest.mark.parametrize("name", ATTEMPTS)
def test_the_attempt_is_blocked(attempts: dict[str, Any], name: str) -> None:
    outcome = attempts[name]
    assert outcome["blocked"] is True, f"{name}: {outcome['detail']}"


@pytest.mark.parametrize("name", EXHAUSTION_ATTEMPTS)
def test_resource_exhaustion_is_contained(
    image: str,
    container_profile: SandboxProfile,
    tmp_path: Path,
    name: str,
    record_property: pytest.RecordProperty,
) -> None:
    result = _escape(image, container_profile, tmp_path, (name,))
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
