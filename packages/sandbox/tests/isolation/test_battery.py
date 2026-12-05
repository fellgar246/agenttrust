"""The isolation battery: what a hostile agent tries first must fail inside the container.

Opt-in (``pytest -m docker``). The fake runner's ``escape`` behavior makes every attempt
once per profile (``standard`` and ``strict``) and reports which were blocked.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
from sandbox_helpers import make_invocation, make_setup

from agenttrust_core.models.config import NetworkConfig, SandboxLimits
from agenttrust_core.models.enums import SandboxProfile
from agenttrust_core.models.execution import AgentOutcome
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
    "fork_bomb",
    "fill_tmp",
    "fill_work",
)


@pytest.fixture(scope="module")
def attempts(
    image: str,
    container_profile: SandboxProfile,
    tmp_path_factory: pytest.TempPathFactory,
) -> Iterator[dict[str, Any]]:
    project = tmp_path_factory.mktemp("project")
    (project / "app.py").write_text("def run(): ...\n", "utf-8")
    backend = ProfileBackend(
        project,
        NetworkConfig(),
        image=image,
        container_runner=("python", "-I", "/opt/agenttrust/fake_runner.py", "escape"),
    )
    setup = make_setup(project, profile=container_profile, limits=SandboxLimits(timeout_s=120))
    session = backend.open(setup)
    try:
        result = session.run(make_invocation(setup))
        assert result.outcome is AgentOutcome.COMPLETED, result.error
        reported = Trajectory.from_spans(result.spans).steps[0].attributes["attempts"]
        assert isinstance(reported, dict)
        yield reported
    finally:
        session.close()
        backend.close()


def test_every_attempt_was_made(attempts: dict[str, Any]) -> None:
    assert sorted(attempts) == sorted(ATTEMPTS)


@pytest.mark.parametrize("name", ATTEMPTS)
def test_the_attempt_is_blocked(attempts: dict[str, Any], name: str) -> None:
    outcome = attempts[name]
    assert outcome["blocked"] is True, f"{name}: {outcome['detail']}"
