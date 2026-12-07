"""Building the runner image from the workspace (``uv build`` and ``docker build`` faked)."""

from __future__ import annotations

import re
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
    def __init__(self, fail: str | None = None, stderr: str = "", stdout: str = "") -> None:
        self.calls: list[list[str]] = []
        self.fail = fail
        self.stderr = stderr
        self.stdout = stdout

    def __call__(self, args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        self.calls.append(args)
        if self.fail is not None and args[0] == self.fail:
            return subprocess.CompletedProcess(args, 2, stdout=self.stdout, stderr=self.stderr)
        if args[:2] == ["uv", "build"]:
            out = Path(args[args.index("--out-dir") + 1])
            (out / f"{args[3].replace('-', '_')}-0.0.0-py3-none-any.whl").write_bytes(b"w")
        return subprocess.CompletedProcess(args, 0, stdout="", stderr="")


def test_the_dockerfile_uses_the_pinned_base_and_an_unprivileged_user() -> None:
    dockerfile = runner_dockerfile()
    froms = [line for line in dockerfile.splitlines() if line.startswith("FROM ")]
    assert froms == [f"FROM {BASE_IMAGE}"]
    assert re.fullmatch(r"\S+@sha256:[0-9a-f]{64}", BASE_IMAGE)
    assert "USER 65532:65532" in dockerfile
    assert "{base_image}" not in dockerfile
    assert images._base_image(dockerfile) == BASE_IMAGE
    with pytest.raises(ImageBuildError, match="exactly one FROM"):
        images._base_image("USER root\n")
    with pytest.raises(ImageBuildError, match="exactly one FROM"):
        images._base_image("FROM one\nFROM two\n")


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
    assert [call[:4] for call in run.calls[:2]] == [
        ["uv", "build", "--package", "agenttrust-core"],
        ["uv", "build", "--package", "agenttrust-cli"],
    ]
    assert run.calls[2][:6] == [
        "docker",
        "build",
        "--progress",
        "plain",
        "--tag",
        RUNNER_IMAGE,
    ]
    assert (tmp_path / "Dockerfile").read_text("utf-8") == runner_dockerfile()
    assert not (tmp_path / "wheels").exists()  # removed once the image is built


@pytest.mark.parametrize(
    ("fail", "message"),
    [
        ("uv", "uv build of agenttrust-core failed (exit 2): boom"),
        ("docker", f"docker build of {RUNNER_IMAGE} failed (exit 2): warning\nboom"),
    ],
)
def test_build_failures_explain_themselves(tmp_path: Path, fail: str, message: str) -> None:
    with pytest.raises(ImageBuildError, match=message.replace("(", r"\(").replace(")", r"\)")):
        build_runner_image(
            tmp_path, workspace=REPO, packages=PRESENT, run=Recorder(fail, "warning\nboom\n")
        )


_DISK_HINT = (
    "Docker's disk is full; `docker system df` shows what uses it, and unused "
    "images or build cache can be removed with `docker image prune` or "
    "`docker builder prune`"
)

_NO_SPACE_CAUSE = (
    "#3 1.204 ERROR: Could not install packages due to an OSError: "
    "[Errno 28] No space left on device"
)
_NO_SPACE_STEP = (
    'ERROR: failed to solve: process "/bin/sh -c python -m pip install" '
    "did not complete successfully: exit code: 1"
)
_NO_SPACE = "\n".join(
    (
        "#2 [1/3] FROM docker.io/library/python:3.12-slim-bookworm",
        "#2 sha256:abc123 10.00MB / 28.24MB 2.1s",
        "#2 1.00MB / 28.24MB",
        "#3 [2/3] RUN python -m pip install --no-cache-dir /tmp/wheels/agenttrust_core.whl",
        _NO_SPACE_CAUSE,
        (
            '#3 ERROR: process "/bin/sh -c python -m pip install" '
            "did not complete successfully: exit code: 1"
        ),
        "------",
        " > [2/3] RUN python -m pip install:",
        (
            "1.204 ERROR: Could not install packages due to an OSError: "
            "[Errno 28] No space left on device"
        ),
        "------",
        _NO_SPACE_STEP,
        "View build details: docker-desktop://dashboard/build/default/default/abc123",
    )
)


def _failed(output: str) -> str:
    return f"docker build of tag failed (exit 2): {output}"


def test_a_buildkit_failure_names_the_cause_and_a_full_disk(tmp_path: Path) -> None:
    detail = f"{_NO_SPACE_CAUSE}\n{_NO_SPACE_STEP}\n{_DISK_HINT}"
    with pytest.raises(ImageBuildError, match=re.escape(_failed(detail))):
        docker_build(
            tmp_path,
            "tag",
            run=Recorder("docker", stderr="transferring context\n", stdout=_NO_SPACE),
        )


_PIP_TRACEBACK_STEP = (
    'ERROR: failed to solve: process "/bin/sh -c python -m pip install" '
    "did not complete successfully: exit code: 2"
)
_PIP_TEMPDIR = (
    "FileNotFoundError: [Errno 2] No usable temporary directory found in "
    "['/tmp', '/var/tmp', '/usr/tmp', '/']"
)
_PIP_TRACEBACK = "\n".join(
    (
        "#7 [3/4] RUN python -m pip install --no-cache-dir /tmp/wheels/agenttrust_core.whl",
        "#7 1.046 ERROR: Exception:",
        "#7 1.046 Traceback (most recent call last):",
        '#7 1.046   File "/usr/local/lib/python3.12/site-packages/pip/_internal/cli/'
        'base_command.py", line 106, in _run_wrapper',
        "#7 1.046     status = _inner_run()",
        "#7 1.046              ^^^^^^^^^^^^",
        '#7 1.046   File "/usr/local/lib/python3.12/tempfile.py", line 224, in '
        "_get_default_tempdir",
        "#7 1.046     raise FileNotFoundError(_errno.ENOENT,",
        f"#7 1.046 {_PIP_TEMPDIR}",
        (
            '#7 ERROR: process "/bin/sh -c python -m pip install" '
            "did not complete successfully: exit code: 2"
        ),
        _PIP_TRACEBACK_STEP,
    )
)


def test_a_pip_traceback_shows_its_exception_and_a_full_temp_dir_is_a_full_disk(
    tmp_path: Path,
) -> None:
    detail = f"{_PIP_TEMPDIR}\n{_PIP_TRACEBACK_STEP}\n{_DISK_HINT}"
    with pytest.raises(ImageBuildError, match=re.escape(_failed(detail))):
        docker_build(tmp_path, "tag", run=Recorder("docker", stdout=_PIP_TRACEBACK))


def test_a_traceback_without_an_exception_line_keeps_the_header(tmp_path: Path) -> None:
    output = "\n".join(
        (
            "#4 [2/2] RUN python -c 'import x'",
            "#4 0.512 Traceback (most recent call last):",
            '#4 0.512   File "<string>", line 1, in <module>',
            '#4 ERROR: process "/bin/sh -c python" did not complete successfully: exit code: 1',
        )
    )
    with pytest.raises(ImageBuildError) as raised:
        docker_build(tmp_path, "tag", run=Recorder("docker", stdout=output))
    message = str(raised.value)
    assert "Traceback (most recent call last):" in message
    assert _DISK_HINT not in message


def test_errno_28_alone_is_a_full_disk(tmp_path: Path) -> None:
    output = "#5 0.300 ERROR: [Errno 28] while writing the layer"
    with pytest.raises(ImageBuildError, match=re.escape(_DISK_HINT)):
        docker_build(tmp_path, "tag", run=Recorder("docker", stdout=output))


def test_an_error_in_another_step_is_the_cause(tmp_path: Path) -> None:
    output = """\
#2 [1/2] RUN true
#2 DONE 0.1s
#4 [2/2] RUN python -m pip install other
error: Could not find a version that satisfies the requirement missing
#4 ERROR: process "/bin/sh -c pip" did not complete successfully: exit code: 1
the summary repeats a warning
ERROR: failed to solve: process "/bin/sh -c pip" did not complete successfully: exit code: 1
View build details: docker-desktop://dashboard/build/other
"""
    cause = "error: Could not find a version that satisfies the requirement missing"
    step = (
        'ERROR: failed to solve: process "/bin/sh -c pip" '
        "did not complete successfully: exit code: 1"
    )
    with pytest.raises(ImageBuildError, match=re.escape(_failed(f"{cause}\n{step}"))):
        docker_build(tmp_path, "tag", run=Recorder("docker", stdout=output))


def test_a_build_without_an_error_line_keeps_the_last_lines(tmp_path: Path) -> None:
    output = """\

#1 [internal] load build definition from Dockerfile
#1 sha256:deadbeef 1.00MB / 2.00MB
#1 1.00MB / 2.00MB
downloading [====>    ] 40%
one
two
three
four
five
six
View build details: docker-desktop://dashboard/build/x

"""
    with pytest.raises(ImageBuildError, match=re.escape(_failed("two\nthree\nfour\nfive\nsix"))):
        docker_build(tmp_path, "tag", run=Recorder("docker", stderr=output))


def test_a_step_that_fails_without_an_error_line_shows_what_it_printed(
    tmp_path: Path,
) -> None:
    step = (
        'ERROR: failed to solve: process "/bin/sh -c python -c ..." '
        "did not complete successfully: exit code: 1"
    )
    output = "\n".join(
        (
            "#4 [1/2] FROM docker.io/library/base",
            "#4 DONE 0.0s",
            "#5 [2/2] RUN python -c \"import sys; sys.exit('boom')\"",
            "#5 0.091 starting",
            "#5 0.120 boom: the step failed",
            (
                '#5 ERROR: process "/bin/sh -c python -c ..." '
                "did not complete successfully: exit code: 1"
            ),
            "------",
            step,
            "View build details: docker-desktop://dashboard/build/x",
        )
    )
    expected = _failed(f"starting\nboom: the step failed\n{step}")
    with pytest.raises(ImageBuildError, match=re.escape(expected)):
        docker_build(tmp_path, "tag", run=Recorder("docker", stdout=output))


def test_a_failed_step_that_printed_nothing_keeps_the_buildkit_line(tmp_path: Path) -> None:
    line = '#5 ERROR: process "/bin/sh -c false" did not complete successfully: exit code: 1'
    with pytest.raises(ImageBuildError, match=re.escape(_failed(line))):
        docker_build(tmp_path, "tag", run=Recorder("docker", stderr=line))


def test_the_failing_step_is_reported_once(tmp_path: Path) -> None:
    line = 'ERROR: failed to solve: process "gcc" did not complete successfully: exit code: 1'
    with pytest.raises(ImageBuildError, match=re.escape(_failed(line))):
        docker_build(tmp_path, "tag", run=Recorder("docker", stderr=line))


def test_a_full_disk_mentioned_only_on_the_desktop_link_still_hints(tmp_path: Path) -> None:
    output = "View build details: docker-desktop://x No space left on device\n"
    with pytest.raises(ImageBuildError, match=re.escape(_failed(_DISK_HINT))):
        docker_build(tmp_path, "tag", run=Recorder("docker", stderr=output))


def test_a_long_build_error_is_capped(tmp_path: Path) -> None:
    line = "ERROR: " + ("x" * 2000)
    with pytest.raises(ImageBuildError, match=re.escape(_failed("ERROR: " + ("x" * 993)))):
        docker_build(tmp_path, "tag", run=Recorder("docker", stderr=line))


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
