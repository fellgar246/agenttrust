"""Fixtures shared by the sandbox tests that need a real Docker daemon."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
from sandbox_helpers import FAKE_RUNNER

from agenttrust_sandbox.container import CONTAINER_USER, RUNNER_IMAGE
from agenttrust_sandbox.images import (
    BASE_IMAGE,
    build_runner_image,
    docker_build,
    find_workspace,
)

TEST_IMAGE = "agenttrust-sandbox-test:local"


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
