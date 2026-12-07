"""The container image the ``standard`` and ``strict`` profiles run the agent in.

Until the packages are published, the image is built from this workspace: wheels of the
core, the sandbox and the SDK (``uv build``), installed on a Python base image pinned
by digest. The sandbox package is what runs the egress proxy inside the image.
"""

from __future__ import annotations

import re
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

_DETAIL_LIMIT: Final = 1000
_DISK_FULL: Final = (
    "No space left on device",
    "[Errno 28]",
    "No usable temporary directory found",
)
"""How a full disk shows up: the OS message, its errno, and Python's ``tempfile``,
which cannot create a directory on a full disk and reports none as usable."""
_DISK_HINT: Final = (
    "Docker's disk is full; `docker system df` shows what uses it, and unused "
    "images or build cache can be removed with `docker image prune` or "
    "`docker builder prune`"
)
_STEP_HEADER: Final = re.compile(r"^#\d+\s+\[")
_DOWNLOAD: Final = re.compile(r"^#\d+\s+sha256:")
_SIZE: Final = re.compile(r"(?:KB|MB|GB)\s*/\s*\d")
_BAR: Final = re.compile(r"\[[=\->. ]{3,}\]")
_STEP_FAILED: Final = re.compile(r"^#(\d+)\s+ERROR:")
"""BuildKit's own line for a failed step, which repeats the command and not its output."""
_STEP_OUTPUT: Final = re.compile(r"^#(\d+)\s+\d+(?:\.\d+)?\s+(.+)$")
"""A line a step printed: ``#<step> <seconds> <text>``."""
_STEP_OUTPUT_LINES: Final = 3
_TRACEBACK_HEADERS: Final = ("Traceback (most recent call last):", "ERROR: Exception:")
"""First line of a Python traceback, plain or as pip prints it."""
_EXCEPTION_LINE: Final = re.compile(r"^[A-Za-z_][\w.]*(?:Error|Exception): ")
"""The last line of a traceback: ``FileNotFoundError: [Errno 2] ...``."""

IMAGE_PACKAGES: Final = (
    ("agenttrust-core", "packages/core"),
    ("agenttrust-sandbox", "packages/sandbox"),
    ("agenttrust", "packages/sdk"),
)
"""Workspace packages installed in the image (distribution name, directory)."""

Runner = Callable[..., "subprocess.CompletedProcess[str]"]


class ImageBuildError(Exception):
    """The image cannot be built; the message says why and how to fix it."""


def _dockerfile_text() -> str:
    return resources.files(__name__).joinpath("runner-python.Dockerfile").read_text("utf-8")


def _base_image(dockerfile: str) -> str:
    """The image reference on the only ``FROM`` line."""
    images = [
        line.removeprefix("FROM ").strip()
        for line in dockerfile.splitlines()
        if line.startswith("FROM ")
    ]
    if len(images) != 1:
        raise ImageBuildError("the runner Dockerfile must contain exactly one FROM line")
    return images[0]


def runner_dockerfile() -> str:
    """The runner Dockerfile. Its ``FROM`` line pins the base image by digest."""
    return _dockerfile_text()


BASE_IMAGE: Final = _base_image(_dockerfile_text())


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


def _is_error_line(line: str) -> bool:
    return "ERROR" in line or "error:" in line


def _keep_build_line(line: str) -> bool:
    """Drop Docker Desktop links, download bars and lines that are only a step header."""
    if not line or "View build details" in line:
        return False
    if _is_error_line(line):
        return True
    if _STEP_HEADER.match(line) or _DOWNLOAD.match(line):
        return False
    return _SIZE.search(line) is None and _BAR.search(line) is None


def _build_detail(output: str) -> str:
    """The useful lines of a failed ``docker build``, capped at about 1,000 characters."""
    useful = [line.strip() for line in output.splitlines() if _keep_build_line(line.strip())]
    errors = [line for line in useful if _is_error_line(line)]
    if errors:
        chosen = (
            _step_output(output, errors[0]) or _traceback_cause(output, errors[0]) or [errors[0]]
        )
        solve = next((line for line in useful if "failed to solve:" in line), None)
        if solve is not None and solve not in chosen:
            chosen.append(solve)
    else:
        chosen = useful[-5:]
    detail = "\n".join(chosen)
    if len(detail) > _DETAIL_LIMIT:
        detail = detail[:_DETAIL_LIMIT].rstrip()
    if any(marker in output for marker in _DISK_FULL):
        detail = "\n".join(part for part in (detail, _DISK_HINT) if part)
    return detail


def _step_output(output: str, first_error: str) -> list[str]:
    """What the failed step printed last, when BuildKit's own line is the first error.

    That line only says the command did not complete. A step that fails without
    printing an error line (``sys.exit("...")``, ``false``) still printed its cause.
    """
    failed = _STEP_FAILED.match(first_error)
    if failed is None:
        return []
    printed = [
        found.group(2).strip()
        for line in output.splitlines()
        if (found := _STEP_OUTPUT.match(line.strip())) and found.group(1) == failed.group(1)
    ]
    return [line for line in printed if _keep_build_line(line)][-_STEP_OUTPUT_LINES:]


def docker_build(
    context: Path, tag: str, *, docker: str = "docker", run: Runner = subprocess.run
) -> None:
    """``docker build --progress plain`` of ``context`` (with its ``Dockerfile``) as ``tag``."""
    try:
        result = run(
            [docker, "build", "--progress", "plain", "--tag", tag, str(context)],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as error:
        raise ImageBuildError(f"docker could not start: {error.strerror}") from None
    if result.returncode != 0:
        output = "\n".join(part for part in (result.stderr, result.stdout) if part)
        detail = _build_detail(output)
        suffix = f": {detail}" if detail else ""
        raise ImageBuildError(f"docker build of {tag} failed (exit {result.returncode}){suffix}")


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


def _traceback_cause(output: str, first_error: str) -> list[str]:
    """The exception a step's Python traceback ended with, when the traceback is the error.

    pip prints ``ERROR: Exception:`` and a traceback whose last line names the cause.
    Without a step number, or without an exception line, there is nothing to add.
    """
    found = _STEP_OUTPUT.match(first_error)
    if found is None or found.group(2).strip() not in _TRACEBACK_HEADERS:
        return []
    printed = [
        match.group(2).strip()
        for line in output.splitlines()
        if (match := _STEP_OUTPUT.match(line.strip())) and match.group(1) == found.group(1)
    ]
    causes = [line for line in printed if _EXCEPTION_LINE.match(line)]
    return causes[-1:]
