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


def _pins(path: Path) -> dict[str, set[str]]:
    pins: dict[str, set[str]] = {}
    for ref in USES_RE.findall(path.read_text(encoding="utf-8")):
        if not ref.startswith("./"):
            action, _, sha = ref.rpartition("@")
            pins.setdefault(action, set()).add(sha)
    return pins


def test_the_gate_template_pins_the_actions_this_repository_runs() -> None:
    """Users copy the template, so it must not lag behind the pins this CI exercises."""
    ours, template = _pins(CI_WORKFLOW), _pins(GATE_TEMPLATE)
    assert all(len(shas) == 1 for shas in [*ours.values(), *template.values()])
    shared = ours.keys() & template.keys()
    assert shared
    assert {action: template[action] for action in shared} == {
        action: ours[action] for action in shared
    }


def test_ci_token_is_read_only() -> None:
    workflow = _load_yaml(CI_WORKFLOW)
    assert workflow["permissions"] == {"contents": "read"}
    for name, job in workflow["jobs"].items():
        permissions = job.get("permissions", {"contents": "read"})
        if name == "gate-comment":
            assert permissions == {"contents": "read", "pull-requests": "write"}
        else:
            assert permissions == {"contents": "read"}, name


def test_dependabot_updates_the_runner_base_and_actions_monthly() -> None:
    path = REPO_ROOT / ".github" / "dependabot.yml"
    assert path.is_file()
    text = path.read_text(encoding="utf-8")
    assert "dockerfile" in text.lower()
    document = _load_yaml(path)
    assert document["version"] == 2
    updates = {item["package-ecosystem"]: item for item in document["updates"]}
    assert set(updates) == {"docker", "github-actions"}
    assert updates["docker"]["directory"] == "/packages/sandbox/src/agenttrust_sandbox/images"
    assert updates["github-actions"]["directory"] == "/"
    docker_ignore = updates["docker"]["ignore"]
    ignored = {item["dependency-name"]: item["update-types"] for item in docker_ignore}
    assert set(ignored["python"]) == {
        "version-update:semver-major",
        "version-update:semver-minor",
    }
    for item in updates.values():
        assert item["schedule"]["interval"] == "monthly"
        assert item["open-pull-requests-limit"] == 5
        assert item["groups"]
        assert item["commit-message"]["prefix"]


def test_trivy_is_installed_from_checksums_written_in_the_action() -> None:
    action = REPO_ROOT / ".github" / "actions" / "install-trivy" / "action.yml"
    text = action.read_text(encoding="utf-8")
    script = text.split("run: |", 1)[1]
    assert len(re.findall(r'sha256="[0-9a-f]{64}"', text)) == 2
    assert "sha256sum --check --strict" in script
    assert "checksums.txt" not in script
    assert script.count("curl ") == 1


def test_the_sandbox_job_scans_the_runner_image() -> None:
    steps = _load_yaml(CI_WORKFLOW)["jobs"]["sandbox"]["steps"]
    commands = [step.get("run", "") for step in steps]
    docker = next(i for i, text in enumerate(commands) if "pytest -m docker" in text)
    scan = next(text for text in commands if "trivy image" in text)
    assert docker < commands.index(scan)
    assert "--severity CRITICAL" in scan
    assert "--ignore-unfixed" in scan
    assert "--exit-code 1" in scan
    assert "--ignorefile .trivyignore" in scan
    assert "--format table" in scan
    assert "--severity HIGH,CRITICAL" in scan
    assert "--exit-code 0" in scan
    assert scan.index("--exit-code 0") < scan.index("--exit-code 1")  # the log, then the gate
    assert "RUNNER_IMAGE" in scan
    assert "agenttrust-runner:" not in scan
    uses = [step.get("uses", "") for step in steps]
    assert "./.github/actions/install-trivy" in uses
    pinned_cache = [
        ref
        for ref in uses
        if ref.startswith("actions/cache@") and SHA_RE.match(ref.rpartition("@")[2])
    ]
    assert pinned_cache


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
        assert script in text
        assert 'if [ "$status" -eq 2 ]' in text
        comment = document["jobs"]["gate-comment"]
        assert "secrets." not in str(comment)
        assert comment["permissions"] == {"contents": "read", "pull-requests": "write"}
        step = comment["steps"][-1]
        assert step["continue-on-error"] is True
        assert step["uses"].startswith("actions/github-script@")
        assert "gate-summary.md" in step["with"]["script"]


def test_only_the_trusted_gate_step_can_use_a_signing_secret() -> None:
    references = re.compile(r"\$\{\{[^}]*\bsecrets\.[^}]*\}\}")
    workflow = _load_yaml(CI_WORKFLOW)
    gate = workflow["jobs"]["gate"]
    trusted = "github.event_name == 'push' && github.ref == 'refs/heads/main'"
    # Other runs get no environment, so pull requests record no deployment.
    assert gate["environment"] == "${{ " + trusted + " && 'gate-signing' || '' }}"
    step = next(item for item in gate["steps"] if item.get("id") == "check-production-gate")
    secret = "${{ " + trusted + " && secrets.AGENTTRUST_SIGNING_KEY || '' }}"
    assert step["env"] == {"AGENTTRUST_SIGNING_KEY": secret}
    assert references.findall(CI_WORKFLOW.read_text(encoding="utf-8")) == [secret]
    assert not references.findall(str(_load_yaml(GATE_TEMPLATE)))


_SCAN_RE = re.compile(r"agenttrust scan (?P<path>[^\s\\]+)")
_SUMMARY_RE = re.compile(r'cat (?P<path>\S+) >> "\$GITHUB_STEP_SUMMARY"')
_READ_RE = re.compile(r"readFileSync\('(?P<path>[^']+)'")


def _published(step: dict[str, Any]) -> list[str]:
    """Files this step publishes: an uploaded artifact or a job summary."""
    uses = str(step.get("uses", ""))
    if uses.startswith("actions/upload-artifact@"):
        return [line.strip() for line in str(step["with"]["path"]).splitlines() if line.strip()]
    run = str(step.get("run", ""))
    if "GITHUB_STEP_SUMMARY" not in run:
        return []
    written = [match["path"] for match in _SUMMARY_RE.finditer(run)]
    # Any other write to the summary (echo, printf, a redirect) is not checked: refuse it.
    return written if run.count("GITHUB_STEP_SUMMARY") == len(written) else ["<unparsed>"]


def _unscanned(document: dict[str, Any]) -> list[str]:
    """Each file a workflow publishes without a passed ``agenttrust scan`` of it first."""
    problems: list[str] = []
    guarded_artifacts: set[str] = set()
    for job_name, job in document["jobs"].items():
        scans: dict[str, str] = {}
        for step in job.get("steps", []):
            for path in _published(step):
                scan_id = scans.get(path)
                condition = str(step.get("if", ""))
                if scan_id is None:
                    problems.append(f"{job_name}: {path} is published without a scan")
                elif f"steps.{scan_id}.outcome == 'success'" not in condition:
                    problems.append(f"{job_name}: {path} is published whatever its scan found")
                elif str(step.get("uses", "")).startswith("actions/upload-artifact@"):
                    guarded_artifacts.add(str(step["with"]["name"]))
            found = _SCAN_RE.search(str(step.get("run", "")))
            if found and "id" in step:
                scans[found["path"]] = str(step["id"])
    for job_name, job in document["jobs"].items():
        downloaded = {
            str(step["with"]["name"])
            for step in job.get("steps", [])
            if str(step.get("uses", "")).startswith("actions/download-artifact@")
        }
        for step in job.get("steps", []):
            script = str(step.get("with", {}).get("script", ""))
            for read in _READ_RE.finditer(script):
                if not downloaded or not downloaded <= guarded_artifacts:
                    problems.append(f"{job_name}: {read['path']} is posted without a scan")
    return problems


def test_every_published_file_is_scanned_first() -> None:
    for path in _ACTION_FILES:
        document = _load_yaml(path)
        published = [
            item
            for job in document["jobs"].values()
            for step in job.get("steps", [])
            for item in _published(step)
        ]
        assert "gate-summary.md" in published, path
        assert _unscanned(document) == [], path


def test_the_check_finds_a_file_published_without_its_scan() -> None:
    document = _load_yaml(CI_WORKFLOW)
    steps = document["jobs"]["gate"]["steps"]
    upload = next(
        step for step in steps if str(step.get("uses", "")).startswith("actions/upload-artifact@")
    )
    upload["if"] = "always()"
    summary = next(step for step in steps if "GITHUB_STEP_SUMMARY" in str(step.get("run", "")))
    summary["run"] = 'echo done >> "$GITHUB_STEP_SUMMARY"'
    scan = next(step for step in steps if "agenttrust scan" in str(step.get("run", "")))
    del scan["id"]
    problems = _unscanned(document)
    assert "gate: <unparsed> is published without a scan" in problems
    assert "gate: gate-summary.md is published without a scan" in problems
    assert "gate-comment: gate-summary.md is posted without a scan" in problems
    coverage = document["jobs"]["coverage"]["steps"]
    upload = next(
        step
        for step in coverage
        if str(step.get("uses", "")).startswith("actions/upload-artifact@")
    )
    upload["if"] = "always()"
    assert "coverage: coverage.xml is published whatever its scan found" in _unscanned(document)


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


def test_the_benchmark_job_compares_after_the_run_and_scans_the_summary() -> None:
    steps = _load_yaml(CI_WORKFLOW)["jobs"]["benchmark"]["steps"]
    runs = [str(step.get("run", "")) for step in steps]
    # The scripted zoo run, not the model-agent replay.
    run_at = next(
        index
        for index, command in enumerate(runs)
        if "examples/zoo" in command and "zoo-llm" not in command and "benchmark run" in command
    )
    compare_at = next(index for index, command in enumerate(runs) if "benchmark compare" in command)
    assert run_at < compare_at
    assert "baseline-seed" in runs[run_at]
    compare = steps[compare_at]
    assert "always()" in str(compare.get("if", ""))
    assert "benchmark-result.json" in str(compare.get("if", ""))
    summary = next(step for step in steps if "GITHUB_STEP_SUMMARY" in str(step.get("run", "")))
    assert "benchmark-compare.md" in str(summary.get("run", ""))
    # The comparison is plain text; a code block keeps one line per row in the summary.
    wrap_at = next(
        index for index, command in enumerate(runs) if "> benchmark-compare.md" in command
    )
    assert compare_at < wrap_at < steps.index(summary)
    assert "echo '```text'" in runs[wrap_at]
    assert "--output benchmark-compare.txt" in runs[compare_at]
    assert "steps.scan-benchmark-compare.outcome == 'success'" in str(summary.get("if", ""))
    assert _unscanned(_load_yaml(CI_WORKFLOW)) == []
