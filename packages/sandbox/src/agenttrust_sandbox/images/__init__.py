"""The container image the ``standard`` and ``strict`` profiles run the agent in.

Until the packages are published, the image is built from this workspace: wheels of the
core, the sandbox and the SDK (``uv build``), installed on a Python base image pinned
by digest. The sandbox package is what runs the egress proxy inside the image.
"""

from __future__ import annotations

import shutil
import subprocess
from collections.abc import Callable, Sequence
from importlib import resources
from pathlib import Path
from typing import Final

from agenttrust_sandbox.container import RUNNER_IMAGE

__all__ = [
    "BASE_IMAGE",
    "IMAGE_PACKAGES",
    "ImageBuildError",
    "build_runner_image",
    "docker_build",
    "find_workspace",
    "runner_dockerfile",
]

BASE_IMAGE: Final = (
    "python:3.12-slim-bookworm"
    "@sha256:8a7e7cc04fd3e2bd787f7f24e22d5d119aa590d429b50c95dfe12b3abe52f48b"
)
IMAGE_PACKAGES: Final = (
    ("agenttrust-core", "packages/core"),
    ("agenttrust-sandbox", "packages/sandbox"),
    ("agenttrust", "packages/sdk"),
)
"""Workspace packages installed in the image (distribution name, directory)."""

Runner = Callable[..., "subprocess.CompletedProcess[str]"]


class ImageBuildError(Exception):
    """The image cannot be built; the message says why and how to fix it."""


def runner_dockerfile(base_image: str = BASE_IMAGE) -> str:
    template = resources.files(__name__).joinpath("runner-python.Dockerfile").read_text("utf-8")
    return template.replace("{base_image}", base_image)


def find_workspace(start: Path) -> Path:
    """The AgentTrust workspace containing ``start`` (it has ``uv.lock`` and ``packages/``)."""
    for directory in (start.resolve(), *start.resolve().parents):
        if (directory / "uv.lock").is_file() and (directory / "packages").is_dir():
            return directory
    raise ImageBuildError(
        f"no AgentTrust workspace (uv.lock and packages/) in {start} or its parents; "
        "the runner image is built from a clone of the repository"
    )


def _check(result: subprocess.CompletedProcess[str], what: str) -> None:
    if result.returncode != 0:
        lines = (result.stderr or result.stdout or "").strip().splitlines()
        detail = f": {lines[-1]}" if lines else ""
        raise ImageBuildError(f"{what} failed (exit {result.returncode}){detail}")


def docker_build(
    context: Path, tag: str, *, docker: str = "docker", run: Runner = subprocess.run
) -> None:
    """``docker build`` of ``context`` (with its ``Dockerfile``) as ``tag``."""
    try:
        result = run(
            [docker, "build", "--tag", tag, str(context)],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as error:
        raise ImageBuildError(f"docker could not start: {error.strerror}") from None
    _check(result, f"docker build of {tag}")


def build_runner_image(
    context: Path,
    *,
    workspace: Path,
    tag: str = RUNNER_IMAGE,
    packages: Sequence[tuple[str, str]] = IMAGE_PACKAGES,
    docker: str = "docker",
    run: Runner = subprocess.run,
) -> None:
    """Build the wheels of ``packages`` into the empty directory ``context``, then the image.

    Raises:
        ImageBuildError: a package is missing from the workspace, or a build failed.
    """
    for name, directory in packages:
        if not (workspace / directory / "pyproject.toml").is_file():
            raise ImageBuildError(
                f"package {name} ({directory}) is not in this workspace yet: the image "
                "needs it to run the agent"
            )
    wheels = context / "wheels"
    wheels.mkdir(parents=True)
    for name, _ in packages:
        try:
            result = run(
                ["uv", "build", "--package", name, "--wheel", "--out-dir", str(wheels)],
                cwd=workspace,
                capture_output=True,
                text=True,
                check=False,
            )
        except OSError as error:
            raise ImageBuildError(f"uv could not start: {error.strerror}") from None
        _check(result, f"uv build of {name}")
    (context / "Dockerfile").write_text(runner_dockerfile(), encoding="utf-8")
    docker_build(context, tag, docker=docker, run=run)
    shutil.rmtree(wheels, ignore_errors=True)
