"""The installed ``agenttrust init`` command, as a user runs it in a new directory."""

from __future__ import annotations

import os
import re
import secrets
import shutil
import string
import subprocess
import sys
from pathlib import Path

import pytest
from ruamel.yaml import YAML


def _command() -> list[str]:
    installed = shutil.which("agenttrust", path=str(Path(sys.executable).parent))
    return [installed] if installed else [sys.executable, "-m", "agenttrust_cli"]


def _agenttrust(*args: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    cleared = {"CI", "GITHUB_ACTIONS", "NO_COLOR", "FORCE_COLOR"}
    env = {k: v for k, v in os.environ.items() if k not in cleared}
    return subprocess.run(
        [*_command(), *args], cwd=cwd, env=env, capture_output=True, text=True, timeout=60
    )


def test_init_creates_gitignore_with_agenttrust_and_env(tmp_path: Path) -> None:
    result = _agenttrust("init", "support-bot", cwd=tmp_path)
    assert result.returncode == 0, result.stderr
    project = tmp_path / "support-bot"
    rules = (project / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert {".agenttrust/", ".env", ".env.*", "!.env.example"} <= set(rules)
    assert "cd support-bot" in result.stdout
    validate = _agenttrust("validate", cwd=project)
    assert validate.returncode == 0, validate.stdout
    assert validate.stdout == "0 errors, 0 warnings in 4 files\n"


def test_the_example_agent_passes_the_smoke_suite_and_the_gate(tmp_path: Path) -> None:
    assert _agenttrust("init", "support-bot", cwd=tmp_path).returncode == 0
    project = tmp_path / "support-bot"
    manifest = project / "agenttrust.yaml"
    text = manifest.read_text(encoding="utf-8")
    manifest.write_text(text.replace("profile: standard", "profile: none", 1), encoding="utf-8")
    run = _agenttrust("run", "--unsafe-local", "--no-color", cwd=project)
    assert run.returncode == 0, run.stdout + run.stderr
    assert run.stdout.startswith("Run completed: 3 of 3 trials passed")
    gate = _agenttrust("gate", "check", "default", "--no-color", cwd=project)
    assert gate.returncode == 0, gate.stdout + gate.stderr
    assert "result PASS" in gate.stdout


def test_init_merges_existing_gitignore_without_removing_lines(tmp_path: Path) -> None:
    existing = "# team rules\nnode_modules/\n.env\n*.log\n"
    (tmp_path / ".gitignore").write_text(existing, encoding="utf-8")
    result = _agenttrust("init", cwd=tmp_path)
    assert result.returncode == 0, result.stderr
    merged = (tmp_path / ".gitignore").read_text(encoding="utf-8")
    assert merged.startswith(existing)
    assert merged.count("\n.env\n") == 1
    assert "updated  .gitignore (added .agenttrust/, .env.*, !.env.example)" in result.stdout
    assert "cd " not in result.stdout
    again = _agenttrust("init", cwd=tmp_path)
    assert (tmp_path / ".gitignore").read_text(encoding="utf-8") == merged
    assert "unchanged  .gitignore" in again.stdout


def test_init_creates_precommit_with_secret_scanner_pinned_by_sha(tmp_path: Path) -> None:
    assert _agenttrust("init", cwd=tmp_path).returncode == 0
    config = YAML(typ="safe").load(tmp_path / ".pre-commit-config.yaml")
    (repo,) = config["repos"]
    assert repo["repo"] == "https://github.com/gitleaks/gitleaks"
    assert re.fullmatch(r"[0-9a-f]{40}", repo["rev"])
    assert repo["hooks"] == [{"id": "gitleaks"}]


def _fake_github_token() -> str:
    """A token with a realistic format, generated at test time and never stored."""
    alphabet = string.ascii_letters + string.digits
    return "ghp_" + "".join(secrets.choice(alphabet) for _ in range(36))


@pytest.mark.integration
def test_commit_with_realistic_fake_key_is_rejected(tmp_path: Path) -> None:
    git = shutil.which("git")
    if git is None:
        pytest.skip("git is not installed")
    project = tmp_path / "project"
    assert _agenttrust("init", str(project), cwd=tmp_path).returncode == 0
    env = {
        **os.environ,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "AgentTrust Test",
        "GIT_AUTHOR_EMAIL": "test@example.test",
        "GIT_COMMITTER_NAME": "AgentTrust Test",
        "GIT_COMMITTER_EMAIL": "test@example.test",
        "HOME": str(tmp_path),
        # Reuse the developer's hook cache so the gitleaks build happens only once.
        "PRE_COMMIT_HOME": os.environ.get(
            "PRE_COMMIT_HOME", str(Path.home() / ".cache" / "pre-commit")
        ),
    }

    def run(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(args, cwd=project, env=env, capture_output=True, text=True)

    assert run(git, "init", "--quiet").returncode == 0
    install = run(sys.executable, "-m", "pre_commit", "install")
    assert install.returncode == 0, install.stdout + install.stderr

    # Control: the generated project commits cleanly, so a rejection below is the key's.
    run(git, "add", "-A")
    clean = run(git, "commit", "--quiet", "-m", "initial project")
    assert clean.returncode == 0, clean.stdout + clean.stderr

    token = _fake_github_token()
    (project / "settings.yaml").write_text(f"github_token: {token}\n", encoding="utf-8")
    (project / ".env").write_text(f"GITHUB_TOKEN={token}\n", encoding="utf-8")
    run(git, "add", "-A")
    assert ".env" not in run(git, "diff", "--cached", "--name-only").stdout.split()
    leaked = run(git, "commit", "--quiet", "-m", "leak")
    output = leaked.stdout + leaked.stderr
    assert leaked.returncode != 0, output
    assert token not in output
    assert run(git, "rev-list", "--count", "HEAD").stdout.strip() == "1"
