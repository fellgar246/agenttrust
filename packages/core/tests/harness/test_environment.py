"""Run environment: git state and CI provider detection."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from agenttrust_core import __version__
from agenttrust_core.harness import environment
from agenttrust_core.harness.environment import ci_provider, git_branch, git_info, run_env

GIT = shutil.which("git")


def _git(root: Path, *args: str) -> None:
    env = {
        **os.environ,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.test",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.test",
    }
    subprocess.run([GIT or "git", "-C", str(root), *args], check=True, env=env, capture_output=True)


@pytest.mark.skipif(GIT is None, reason="git is not installed")
def test_git_info_reports_sha_and_dirty_state(tmp_path: Path) -> None:
    _git(tmp_path, "init", "--quiet")
    (tmp_path / "agenttrust.yaml").write_text("version: 1\n", encoding="utf-8")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "--quiet", "-m", "initial")
    clean = git_info(tmp_path)
    assert clean is not None
    assert len(clean.sha) == 40
    assert not clean.dirty
    (tmp_path / "new.yaml").write_text("x: 1\n", encoding="utf-8")
    dirty = git_info(tmp_path)
    assert dirty is not None
    assert (dirty.sha, dirty.dirty) == (clean.sha, True)


@pytest.mark.skipif(GIT is None, reason="git is not installed")
def test_git_branch_uses_head_or_ci_when_detached(tmp_path: Path) -> None:
    _git(tmp_path, "init", "--quiet", "-b", "main")
    (tmp_path / "agenttrust.yaml").write_text("version: 1\n", encoding="utf-8")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "--quiet", "-m", "initial")
    assert git_branch(tmp_path, {}) == "main"
    _git(tmp_path, "checkout", "--quiet", "--detach")
    assert git_branch(tmp_path, {}) is None
    assert git_branch(tmp_path, {"GITHUB_REF_NAME": "release"}) == "release"
    both = {"GITHUB_HEAD_REF": "feature", "GITHUB_REF_NAME": "release"}
    assert git_branch(tmp_path, both) == "feature"


def test_git_branch_outside_a_repository(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    assert git_branch(tmp_path, {}) is None
    assert git_branch(tmp_path, {"GITHUB_REF_NAME": "main"}) == "main"


def test_git_info_outside_a_repository(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    assert git_info(tmp_path) is None


def test_git_info_without_git(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(environment.shutil, "which", lambda name: None)
    assert git_info(tmp_path) is None


@pytest.mark.parametrize("failure", [OSError("no exec"), subprocess.TimeoutExpired("git", 5)])
def test_git_info_when_git_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: Exception
) -> None:
    def broken(*args: object, **kwargs: object) -> None:
        raise failure

    monkeypatch.setattr(environment.subprocess, "run", broken)
    assert git_info(tmp_path) is None


@pytest.mark.parametrize(
    ("environ", "provider"),
    [
        ({}, None),
        ({"GITHUB_ACTIONS": "true", "CI": "true"}, "github-actions"),
        ({"GITLAB_CI": "true"}, "gitlab-ci"),
        ({"CODEBUILD_BUILD_ID": "build:1"}, "aws-codebuild"),
        ({"CI": "TRUE"}, "generic"),
        ({"CI": "1"}, "generic"),
        ({"CI": "false"}, None),
    ],
)
def test_ci_provider(environ: dict[str, str], provider: str | None) -> None:
    assert ci_provider(environ) == provider


def test_run_env(monkeypatch: pytest.MonkeyPatch) -> None:
    env = run_env({"GITHUB_ACTIONS": "true"})
    assert env.core_version == __version__
    assert env.ci_provider == "github-actions"
    assert env.git_branch is None
    assert env.python.count(".") == 2
    assert "-" in env.platform
    for variable, _ in environment.CI_PROVIDERS:
        monkeypatch.delenv(variable, raising=False)
    monkeypatch.delenv("CI", raising=False)
    assert run_env().ci_provider is None
