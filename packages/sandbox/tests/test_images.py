"""Building the runner image from the workspace (``uv build`` and ``docker build`` faked)."""

from __future__ import annotations

import subprocess
from importlib.metadata import version
from pathlib import Path
from typing import Any

import pytest

from agenttrust_sandbox import __version__, images
from agenttrust_sandbox.container import RUNNER_IMAGE
from agenttrust_sandbox.images import (
    BASE_IMAGE,
    IMAGE_PACKAGES,
    ImageBuildError,
    build_runner_image,
    docker_build,
    find_workspace,
    runner_dockerfile,
)
from agenttrust_sandbox.images.__main__ import main

REPO = Path(__file__).resolve().parents[3]
PRESENT = (("agenttrust-core", "packages/core"), ("agenttrust-cli", "packages/cli"))


def test_the_runner_image_is_tagged_with_the_installed_version() -> None:
    # _version.py is written by hand; it must match the version in pyproject.toml.
    assert __version__ == version("agenttrust-sandbox")
    assert f"agenttrust-runner:{__version__}" == RUNNER_IMAGE


class Recorder:
    def __init__(self, fail: str | None = None, stderr: str = "") -> None:
        self.calls: list[list[str]] = []
        self.fail = fail
        self.stderr = stderr

    def __call__(self, args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        self.calls.append(args)
        if self.fail is not None and args[0] == self.fail:
            return subprocess.CompletedProcess(args, 2, stdout="", stderr=self.stderr)
        if args[:2] == ["uv", "build"]:
            out = Path(args[args.index("--out-dir") + 1])
            (out / f"{args[3].replace('-', '_')}-0.0.0-py3-none-any.whl").write_bytes(b"w")
        return subprocess.CompletedProcess(args, 0, stdout="", stderr="")


def test_the_dockerfile_uses_the_pinned_base_and_an_unprivileged_user() -> None:
    dockerfile = runner_dockerfile()
    assert dockerfile.splitlines()[2] == f"FROM {BASE_IMAGE}"
    assert "@sha256:" in BASE_IMAGE
    assert "USER 65532:65532" in dockerfile
    assert "{base_image}" not in dockerfile


def test_the_workspace_is_found_from_inside_it(tmp_path: Path) -> None:
    assert find_workspace(REPO / "packages" / "sandbox" / "src") == REPO
    with pytest.raises(ImageBuildError, match="no AgentTrust workspace"):
        find_workspace(tmp_path)


def test_the_image_needs_every_package() -> None:
    assert ("agenttrust", "packages/sdk") in IMAGE_PACKAGES
    assert ("agenttrust-sandbox", "packages/sandbox") in IMAGE_PACKAGES
    assert "agenttrust_sandbox-*.whl" in runner_dockerfile()
    missing = (("agenttrust", "packages/not-there"),)
    with pytest.raises(ImageBuildError, match=r"package agenttrust \(packages/not-there\)"):
        build_runner_image(Path("/unused"), workspace=REPO, packages=missing)


def test_a_build_makes_wheels_then_the_image(tmp_path: Path) -> None:
    run = Recorder()
    build_runner_image(tmp_path, workspace=REPO, packages=PRESENT, run=run)
    assert [call[:4] for call in run.calls] == [
        ["uv", "build", "--package", "agenttrust-core"],
        ["uv", "build", "--package", "agenttrust-cli"],
        ["docker", "build", "--tag", RUNNER_IMAGE],
    ]
    assert (tmp_path / "Dockerfile").read_text("utf-8") == runner_dockerfile()
    assert not (tmp_path / "wheels").exists()  # removed once the image is built


@pytest.mark.parametrize(
    ("fail", "message"),
    [
        ("uv", "uv build of agenttrust-core failed (exit 2): boom"),
        ("docker", f"docker build of {RUNNER_IMAGE} failed (exit 2): boom"),
    ],
)
def test_build_failures_explain_themselves(tmp_path: Path, fail: str, message: str) -> None:
    with pytest.raises(ImageBuildError, match=message.replace("(", r"\(").replace(")", r"\)")):
        build_runner_image(
            tmp_path, workspace=REPO, packages=PRESENT, run=Recorder(fail, "warning\nboom\n")
        )


def test_a_failure_without_output(tmp_path: Path) -> None:
    with pytest.raises(ImageBuildError, match=r"failed \(exit 2\)$"):
        docker_build(tmp_path, "t", run=Recorder("docker"))


def test_missing_tools(tmp_path: Path) -> None:
    def missing(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise FileNotFoundError(2, "No such file or directory")

    with pytest.raises(ImageBuildError, match="uv could not start"):
        build_runner_image(tmp_path, workspace=REPO, packages=PRESENT, run=missing)
    with pytest.raises(ImageBuildError, match="docker could not start"):
        docker_build(tmp_path, "t", run=missing)


def test_the_command_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    assert main(["build"]) == 1
    assert "error: no AgentTrust workspace" in capsys.readouterr().err

    built: list[tuple[Path, str]] = []

    def build(context: Path, *, workspace: Path, tag: str) -> None:
        built.append((workspace, tag))

    monkeypatch.chdir(REPO)
    monkeypatch.setattr(images.__main__, "build_runner_image", build)  # type: ignore[attr-defined]
    assert main(["build", "--tag", "agenttrust-runner:test"]) == 0
    assert built == [(REPO, "agenttrust-runner:test")]
    assert capsys.readouterr().out.endswith("built agenttrust-runner:test\n")
