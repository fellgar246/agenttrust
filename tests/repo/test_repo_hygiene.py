"""Repository hygiene: secret scanning, pinned dependencies and CI permissions."""

from __future__ import annotations

import os
import re
import secrets
import shutil
import string
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from ruamel.yaml import YAML

REPO_ROOT = Path(__file__).resolve().parents[2]
PRECOMMIT_CONFIG = REPO_ROOT / ".pre-commit-config.yaml"
GITLEAKS_CONFIG = REPO_ROOT / ".gitleaks.toml"
CI_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "ci.yml"
GATE_TEMPLATE = REPO_ROOT / "examples" / "ci" / "github-actions.yml"
_ACTION_FILES = (CI_WORKFLOW, GATE_TEMPLATE)

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*(?P<ref>\S+)", re.MULTILINE)


def _load_yaml(path: Path) -> Any:
    return YAML(typ="safe").load(path.read_text(encoding="utf-8"))


def _remote_repos() -> list[dict[str, Any]]:
    config = _load_yaml(PRECOMMIT_CONFIG)
    return [repo for repo in config["repos"] if repo["repo"] not in {"local", "meta"}]


def _gitleaks_repos() -> list[dict[str, Any]]:
    return [r for r in _remote_repos() if any(h["id"] == "gitleaks" for h in r["hooks"])]


def test_repo_precommit_includes_gitleaks() -> None:
    gitleaks = _gitleaks_repos()
    assert len(gitleaks) == 1, "exactly one gitleaks hook is expected"
    assert SHA_RE.match(str(gitleaks[0]["rev"])), "gitleaks must be pinned by commit SHA"


def test_every_remote_precommit_hook_is_pinned_by_sha() -> None:
    unpinned = [repo["repo"] for repo in _remote_repos() if not SHA_RE.match(str(repo["rev"]))]
    assert unpinned == []


def test_every_ci_action_is_pinned_by_sha() -> None:
    refs = [
        ref for path in _ACTION_FILES for ref in USES_RE.findall(path.read_text(encoding="utf-8"))
    ]
    assert refs, "the workflow is expected to use actions"
    # A `./` action is this repository. Third-party actions are pinned by commit SHA.
    local = [ref for ref in refs if ref.startswith("./")]
    remote = [ref for ref in refs if ref not in local]
    unpinned = [ref for ref in remote if not SHA_RE.match(ref.rpartition("@")[2])]
    assert unpinned == []
    missing = [
        ref for ref in local if not (REPO_ROOT / ref.removeprefix("./") / "action.yml").is_file()
    ]
    assert missing == []


def test_ci_token_is_read_only() -> None:
    workflow = _load_yaml(CI_WORKFLOW)
    assert workflow["permissions"] == {"contents": "read"}
    for name, job in workflow["jobs"].items():
        permissions = job.get("permissions", {"contents": "read"})
        if name == "gate-comment":
            assert permissions == {"contents": "read", "pull-requests": "write"}
        else:
            assert permissions == {"contents": "read"}, name


def test_the_gate_job_builds_the_runner_image_before_the_run() -> None:
    for path in _ACTION_FILES:
        steps = _load_yaml(path)["jobs"]["gate"]["steps"]
        commands = [step.get("run", "") for step in steps]
        build = next(i for i, text in enumerate(commands) if "sandbox.images build" in text)
        run = next(i for i, text in enumerate(commands) if "agenttrust run " in text)
        assert build < run, path


def test_the_gate_comment_uses_the_summary_and_no_secrets() -> None:
    script = "actions/github-script@3a2844b7e9c422d3c10d287c895573f7108da1b3"
    for path in _ACTION_FILES:
        text = path.read_text(encoding="utf-8")
        document = _load_yaml(path)
        assert "secrets." not in text
        assert script in text
        assert 'if [ "$status" -eq 2 ]' in text
        comment = document["jobs"]["gate-comment"]
        assert comment["permissions"] == {"contents": "read", "pull-requests": "write"}
        step = comment["steps"][-1]
        assert step["continue-on-error"] is True
        assert step["uses"].startswith("actions/github-script@")
        assert "gate-summary.md" in step["with"]["script"]


def _fake_github_token() -> str:
    """A token with a realistic format, generated at test time and never stored."""
    alphabet = string.ascii_letters + string.digits
    return "ghp_" + "".join(secrets.choice(alphabet) for _ in range(36))


def _isolated_git_env(home: Path) -> dict[str, str]:
    env = dict(os.environ)
    env.update(
        {
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "AgentTrust Test",
            "GIT_AUTHOR_EMAIL": "test@example.test",
            "GIT_COMMITTER_NAME": "AgentTrust Test",
            "GIT_COMMITTER_EMAIL": "test@example.test",
            "HOME": str(home),
        }
    )
    # Reuse the developer's hook cache so the gitleaks build happens only once.
    env.setdefault("PRE_COMMIT_HOME", str(Path.home() / ".cache" / "pre-commit"))
    return env


@pytest.mark.integration
def test_commit_with_realistic_fake_key_is_rejected(tmp_path: Path) -> None:
    git = shutil.which("git")
    if git is None:
        pytest.skip("git is not installed")

    repo = tmp_path / "repo"
    repo.mkdir()
    env = _isolated_git_env(tmp_path)

    def run(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(args, cwd=repo, env=env, capture_output=True, text=True, check=False)

    assert run(git, "init", "--quiet").returncode == 0
    YAML().dump({"repos": _gitleaks_repos()}, repo / ".pre-commit-config.yaml")
    shutil.copy(GITLEAKS_CONFIG, repo / ".gitleaks.toml")
    install = run(sys.executable, "-m", "pre_commit", "install")
    assert install.returncode == 0, install.stdout + install.stderr

    # Control: a clean commit goes through, so a rejection below is caused by the key.
    (repo / "README.md").write_text("clean\n", encoding="utf-8")
    run(git, "add", "-A")
    clean = run(git, "commit", "--quiet", "-m", "clean")
    assert clean.returncode == 0, clean.stdout + clean.stderr

    token = _fake_github_token()
    (repo / "settings.env").write_text(f"GITHUB_TOKEN={token}\n", encoding="utf-8")
    run(git, "add", "settings.env")
    leaked = run(git, "commit", "--quiet", "-m", "leak")

    output = leaked.stdout + leaked.stderr
    assert leaked.returncode != 0, output
    assert token not in output, "the hook must redact the secret in its output"
    assert run(git, "rev-list", "--count", "HEAD").stdout.strip() == "1"
