"""Fixtures shared by the sandbox tests that need a real Docker daemon."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
from sandbox_helpers import FAKE_RUNNER

from agenttrust_core.models.enums import SandboxProfile
from agenttrust_sandbox.container import CONTAINER_USER, RUNNER_IMAGE
from agenttrust_sandbox.images import (
    BASE_IMAGE,
    build_runner_image,
    docker_build,
    find_workspace,
)

TEST_IMAGE = "agenttrust-sandbox-test:local"
EGRESS_IMAGE = "agenttrust-egress-test:local"


def docker_running() -> bool:
    try:
        result = subprocess.run(
            ["docker", "version", "--format", "{{.Server.Version}}"],  # noqa: S607
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


def runsc_registered() -> bool:
    """Whether Docker lists the gVisor runtime (``runsc``)."""
    try:
        result = subprocess.run(
            ["docker", "info", "--format", "{{range $name, $_ := .Runtimes}}{{$name}} {{end}}"],  # noqa: S607
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0 and "runsc" in result.stdout.split()


@pytest.fixture(
    scope="session",
    params=(SandboxProfile.STANDARD, SandboxProfile.STRICT),
    ids=("standard", "strict"),
)
def container_profile(request: pytest.FixtureRequest) -> SandboxProfile:
    """Profile for a real container trial. ``strict`` needs ``runsc`` in Docker.

    ``AGENTTRUST_REQUIRE_GVISOR=1`` turns a missing runtime into a failure, so CI
    cannot skip the gVisor run.
    """
    profile: SandboxProfile = request.param
    if profile is SandboxProfile.STRICT and not runsc_registered():
        message = "runsc is not registered in Docker"
        if os.environ.get("AGENTTRUST_REQUIRE_GVISOR") == "1":
            pytest.fail(message)
        pytest.skip(message)
    return profile


@pytest.fixture(scope="session")
def runsc_is_registered() -> bool:
    """The runtime check, for tests that branch instead of skipping."""
    return runsc_registered()


@pytest.fixture(scope="session")
def image(tmp_path_factory: pytest.TempPathFactory) -> str:
    """An image with the fake runner on the runner image's pinned base."""
    if not docker_running():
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


@pytest.fixture(scope="session")
def runner_image(tmp_path_factory: pytest.TempPathFactory) -> str:
    """The real runner image, built from this workspace (core and SDK wheels)."""
    if not docker_running():
        pytest.skip("Docker is not running")
    build_runner_image(
        tmp_path_factory.mktemp("runner-image"), workspace=find_workspace(Path(__file__))
    )
    return RUNNER_IMAGE


@pytest.fixture(scope="session")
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
