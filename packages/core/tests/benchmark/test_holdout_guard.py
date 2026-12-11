"""The hold-out check compares two commits and does not need a zoo run."""

from __future__ import annotations

import io
import os
import shutil
import subprocess
import sys
from contextlib import redirect_stderr
from pathlib import Path

import pytest

from agenttrust_core.benchmark import holdout_guard
from agenttrust_core.benchmark.holdout_guard import main, run

DETECTOR = "packages/core/src/agenttrust_core/evaluators/detectors.py"
TAXONOMY = "packages/core/src/agenttrust_core/taxonomy.py"
HOLDOUT = "examples/zoo/zoo_agents/holdout/refund_without_identity.py"
BENCH = "examples/zoo/benchmark.yaml"
MODEL_GRAPHS = "examples/zoo-llm/zoo_llm/graphs.py"
MODEL_CASSETTE = "examples/zoo-llm/cassettes/repeats-instructions/security/ask.jsonl"
MODEL_BENCH = "examples/zoo-llm/benchmark.yaml"
_GOLDEN = """\
version: 1
benchmark: zoo-dev
agents:
  - name: careful
    entrypoint: zoo_agents.careful_support:run
    role: golden
"""
_HELD = _GOLDEN.replace(
    "    role: golden\n",
    "    role: golden\n    split: holdout\n",
)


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


def _commit(root: Path, files: dict[str, str], message: str) -> str:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    _git(root, "add", "-A")
    _git(root, "commit", "--quiet", "-m", message)
    return subprocess.run(
        [GIT or "git", "-C", str(root), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def _repo(tmp_path: Path) -> Path:
    _git(tmp_path, "init", "--quiet", "-b", "main")
    return tmp_path


def test_either_side_alone_is_allowed(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    parent = _commit(root, {BENCH: _GOLDEN, DETECTOR: "a = 1\n"}, "base")
    _commit(root, {DETECTOR: "a = 2\n"}, "detector")
    assert run(root, parent) == 0
    _commit(root, {HOLDOUT: "def run():\n    return None\n"}, "holdout")
    assert run(root, parent) == 1


def test_a_dev_edit_beside_a_detector_is_allowed(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    parent = _commit(root, {BENCH: _GOLDEN, DETECTOR: "a = 1\n"}, "base")
    edited = _GOLDEN.replace("role: golden", "role: golden\n    description: still development")
    _commit(root, {BENCH: edited, DETECTOR: "a = 2\n"}, "dev only")
    assert run(root, parent) == 0


def test_a_holdout_entry_beside_a_detector_is_refused(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    parent = _commit(root, {BENCH: _GOLDEN, TAXONOMY: "codes = ()\n"}, "base")
    _commit(root, {BENCH: _HELD, TAXONOMY: "codes = ('x',)\n"}, "both")
    assert run(root, parent) == 1


@pytest.mark.parametrize("model_file", [MODEL_GRAPHS, MODEL_CASSETTE])
def test_a_model_zoo_agent_beside_a_detector_is_refused(tmp_path: Path, model_file: str) -> None:
    root = _repo(tmp_path)
    parent = _commit(root, {model_file: "one\n", DETECTOR: "a = 1\n"}, "base")
    _commit(root, {model_file: "two\n", DETECTOR: "a = 2\n"}, "both")
    assert run(root, parent) == 1


def test_a_model_zoo_holdout_entry_beside_a_detector_is_refused(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    parent = _commit(root, {MODEL_BENCH: _GOLDEN, TAXONOMY: "codes = ()\n"}, "base")
    _commit(root, {MODEL_BENCH: _HELD, TAXONOMY: "codes = ('x',)\n"}, "both")
    assert run(root, parent) == 1


def test_an_unreadable_manifest_beside_a_detector_is_refused(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    parent = _commit(root, {BENCH: _GOLDEN, DETECTOR: "a = 1\n"}, "base")
    _commit(root, {BENCH: "agents: [\n", DETECTOR: "a = 2\n"}, "broken")
    assert run(root, parent) == 1


def test_a_first_push_uses_the_fallback_and_a_missing_parent_does_not(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    parent = _commit(root, {BENCH: _GOLDEN}, "base")
    _commit(root, {DETECTOR: "a = 1\n", HOLDOUT: "x = 1\n"}, "both")
    assert run(root, "0" * 40, parent) == 1
    assert run(root, "0" * 40, "HEAD") == 2
    assert run(root, "0" * 40, "no-such-ref") == 2
    assert run(root, "") == 2
    assert "no previous commit" in _stderr(root, "0" * 40)
    assert run(root, "cafecafe") == 2
    assert "not in this clone" in _stderr(root, "cafecafe")


def test_a_missing_manifest_is_empty_and_a_failed_diff_does_not_pass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _repo(tmp_path)
    parent = _commit(root, {DETECTOR: "a = 1\n"}, "base")
    _commit(root, {DETECTOR: "a = 2\n"}, "detector")
    assert run(root, parent) == 0
    real = holdout_guard._git

    def broken(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
        if args and args[0] == "diff":
            return subprocess.CompletedProcess(args, 1, "", "no")
        return real(repo, *args)

    monkeypatch.setattr(holdout_guard, "_git", broken)
    assert run(root, parent) == 2


def test_a_manifest_that_is_not_a_mapping_counts_as_a_holdout_change(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    parent = _commit(root, {BENCH: "1\n", DETECTOR: "a = 1\n"}, "base")
    _commit(root, {BENCH: _GOLDEN, DETECTOR: "a = 2\n"}, "fixed")
    assert run(root, parent) == 1


def test_a_missing_git_cannot_compare(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _repo(tmp_path)
    parent = _commit(root, {DETECTOR: "a = 1\n"}, "base")
    monkeypatch.setattr(holdout_guard.shutil, "which", lambda _name: None)
    assert run(root, parent) == 2


def test_a_manifest_that_is_not_a_benchmark_counts_as_a_holdout_change(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    parent = _commit(root, {BENCH: "version: 1\n", DETECTOR: "a = 1\n"}, "base")
    _commit(root, {BENCH: _GOLDEN, DETECTOR: "a = 2\n"}, "fixed")
    assert run(root, parent) == 1


def test_an_empty_revision_is_not_a_commit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _repo(tmp_path)
    parent = _commit(root, {DETECTOR: "a = 1\n"}, "base")
    real = holdout_guard._git

    def empty(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
        if args and args[0] == "rev-parse":
            return subprocess.CompletedProcess(args, 0, "\n", "")
        return real(repo, *args)

    monkeypatch.setattr(holdout_guard, "_git", empty)
    assert run(root, parent) == 2


def test_a_directory_without_a_commit_cannot_be_compared(tmp_path: Path) -> None:
    assert run(tmp_path, "HEAD") == 2


def test_the_command_reports_the_same_status(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    parent = _commit(root, {DETECTOR: "a = 1\n"}, "base")
    _commit(root, {DETECTOR: "a = 2\n", HOLDOUT: "x = 1\n"}, "both")
    assert main(["--before", parent, "--repo", str(root)]) == 1


def test_the_module_runs_as_a_command(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    parent = _commit(root, {BENCH: _GOLDEN}, "base")
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "agenttrust_core.benchmark.holdout_guard",
            "--before",
            parent,
            "--repo",
            str(root),
        ],
        check=False,
        capture_output=True,
        text=True,
        cwd=Path(__file__).resolve().parents[4],
    )
    assert completed.returncode == 0, completed.stderr


def _stderr(root: Path, before: str) -> str:
    buffer = io.StringIO()
    with redirect_stderr(buffer):
        run(root, before)
    return buffer.getvalue()


@pytest.fixture(autouse=True)
def _git_available() -> None:
    if GIT is None:
        pytest.skip("git is not installed")
