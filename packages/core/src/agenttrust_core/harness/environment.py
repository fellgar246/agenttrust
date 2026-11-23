"""Where a run happens: git state of the project and the execution environment."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
from collections.abc import Mapping
from pathlib import Path
from typing import Final

from agenttrust_core import __version__
from agenttrust_core.models.base import ATModel
from agenttrust_core.models.domain import RunEnv

__all__ = ["CI_PROVIDERS", "GitInfo", "ci_provider", "git_info", "run_env"]

_GIT_TIMEOUT_S: Final = 5

CI_PROVIDERS: Final = (
    ("GITHUB_ACTIONS", "github-actions"),
    ("GITLAB_CI", "gitlab-ci"),
    ("CODEBUILD_BUILD_ID", "aws-codebuild"),
    ("BUILDKITE", "buildkite"),
    ("CIRCLECI", "circleci"),
    ("JENKINS_URL", "jenkins"),
)
"""``(environment variable, provider name)``, checked in order."""


class GitInfo(ATModel):
    sha: str
    dirty: bool
    """Uncommitted changes in tracked or untracked files."""


def _git(root: Path, *args: str) -> str | None:
    git = shutil.which("git")
    if git is None:
        return None
    try:
        result = subprocess.run(  # noqa: S603 - fixed arguments, no shell
            [git, "-C", str(root), *args],
            capture_output=True,
            text=True,
            timeout=_GIT_TIMEOUT_S,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result.stdout if result.returncode == 0 else None


def git_info(root: Path) -> GitInfo | None:
    """The commit the project is at, or ``None`` outside a git repository."""
    sha = _git(root, "rev-parse", "HEAD")
    if sha is None:
        return None
    status = _git(root, "status", "--porcelain")
    return GitInfo(sha=sha.strip(), dirty=bool(status and status.strip()))


def ci_provider(environ: Mapping[str, str] | None = None) -> str | None:
    """The CI service running this process, ``generic`` for an unknown one with ``CI``."""
    env = os.environ if environ is None else environ
    for variable, name in CI_PROVIDERS:
        if env.get(variable):
            return name
    if env.get("CI", "").strip().lower() in {"true", "1"}:
        return "generic"
    return None


def run_env(environ: Mapping[str, str] | None = None) -> RunEnv:
    """Versions and platform recorded with every run."""
    return RunEnv(
        core_version=__version__,
        python=platform.python_version(),
        platform=f"{platform.system().lower()}-{platform.machine().lower()}",
        ci_provider=ci_provider(environ),
    )
