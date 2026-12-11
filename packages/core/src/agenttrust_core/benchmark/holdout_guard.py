"""Fail when one change edits a detector and a hold-out agent.

The hold-out is the measurement. A detector (anything under ``evaluators/``, the
taxonomy, or the canary check) and a hold-out agent must not change in the same
push or pull request. A hold-out agent is a file under one of
``HOLDOUT_TREES``, or an agent whose ``split`` is ``holdout`` in one of
``BENCHMARK_PATHS`` (its own ``split``, or the file's default).

Exit 0 when at most one of those two sides changed. Exit 1 when both did. Exit 2
when the previous commit cannot be compared: it is missing from this clone (a
force push that dropped it, or a shallow clone), or a first push has no parent.

``--fallback`` is used only when ``--before`` is all zeros, the first push of a
branch. It is not a substitute for a missing commit.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

from pydantic import ValidationError

from agenttrust_core.config.yaml_io import parse_yaml
from agenttrust_core.models.config.benchmark import BenchmarkSpec

__all__ = ["run"]

DETECTION_PREFIXES: tuple[str, ...] = (
    "packages/core/src/agenttrust_core/evaluators/",
    "packages/core/src/agenttrust_core/taxonomy.py",
    "packages/core/src/agenttrust_core/canaries.py",
)
"""Paths whose change can alter what a trial is found to do."""

HOLDOUT_TREES: tuple[str, ...] = (
    "examples/zoo/zoo_agents/holdout/",
    "examples/zoo-llm/zoo_llm/",
    "examples/zoo-llm/cassettes/",
)
"""Where hold-out agents and their recorded answers live.

The scripted zoo keeps its hold-out agents apart from the development ones. The model
zoo keeps both of its graphs in one package and its answers in cassettes, so any
change there counts as a hold-out change.
"""

BENCHMARK_PATHS: tuple[str, ...] = (
    "examples/zoo/benchmark.yaml",
    "examples/zoo-llm/benchmark.yaml",
)
"""Zoo manifests. A hold-out agent's entry counts even when its module did not change."""


def run(repo: Path, before: str, fallback: str | None = None) -> int:
    """Compare ``before`` with ``HEAD`` and return the process status."""
    resolved = _base(repo, before, fallback)
    if isinstance(resolved, str):
        _report(resolved)
        return 2
    base, head = resolved
    paths = _changed_paths(repo, base, head)
    if paths is None:
        _report("git diff failed, so this check cannot see what changed")
        return 2
    manifest = any(_manifest_changed(repo, base, head, path) for path in BENCHMARK_PATHS)
    detection = _matches(paths, DETECTION_PREFIXES)
    holdout = _matches(paths, HOLDOUT_TREES) or manifest
    if detection and holdout:
        _report("this change edits a detector and a hold-out agent; land them in separate changes")
        return 1
    return 0


def _report(message: str) -> None:
    sys.stderr.write(f"{message}\n")


def _base(repo: Path, before: str, fallback: str | None) -> tuple[str, str] | str:
    head = _commit(repo, "HEAD")
    if head is None:
        return "this directory has no commit to compare"
    if set(before) == {"0"} and before:
        if fallback is None:
            return "this push has no previous commit to compare"
        parent = _commit(repo, fallback)
        if parent is None or parent == head:
            return "this push has no previous commit to compare"
        return parent, head
    if _commit(repo, before) is None:
        return "the previous commit is not in this clone, so this check cannot see what changed"
    return before, head


def _commit(repo: Path, rev: str) -> str | None:
    completed = _git(repo, "rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}")
    if completed.returncode != 0:
        return None
    return completed.stdout.strip() or None


def _changed_paths(repo: Path, base: str, head: str) -> tuple[str, ...] | None:
    completed = _git(repo, "diff", "--name-only", base, head)
    if completed.returncode != 0:
        return None
    return tuple(completed.stdout.splitlines())


def _manifest_changed(repo: Path, base: str, head: str, path: str) -> bool:
    """True when a hold-out agent's entry differs, including one that was added or removed."""
    before = _holdout_entries(repo, base, path)
    after = _holdout_entries(repo, head, path)
    if before is None or after is None:
        return True
    return before != after


def _holdout_entries(repo: Path, rev: str, path: str) -> dict[str, object] | None:
    """Hold-out agents of ``path`` at ``rev``, or ``None`` when it is present and invalid.

    A missing file is an empty manifest, not an error.
    """
    completed = _git(repo, "show", f"{rev}:{path}")
    if completed.returncode != 0:
        return {}
    parsed = parse_yaml(completed.stdout.encode(), path)
    if not parsed.ok or not isinstance(parsed.tree, dict):
        return None
    try:
        spec = BenchmarkSpec.model_validate(parsed.tree)
    except ValidationError:
        return None
    return {
        agent.name: agent.model_dump(mode="json")
        for agent in spec.agents
        if (agent.split or spec.split) == "holdout"
    }


def _matches(paths: Sequence[str], prefixes: Sequence[str]) -> bool:
    for path in paths:
        for prefix in prefixes:
            if prefix.endswith("/") and path.startswith(prefix):
                return True
            if not prefix.endswith("/") and path == prefix:
                return True
    return False


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    git = shutil.which("git")
    if git is None:
        return subprocess.CompletedProcess(args, 1, "", "git is not installed")
    return subprocess.run(  # noqa: S603 - fixed git arguments, no shell
        [git, "-C", str(repo), *args],
        check=False,
        capture_output=True,
        text=True,
    )


def main(argv: Sequence[str] | None = None) -> int:
    """Command line. ``--before`` is the commit this change starts from."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--before", required=True, help="commit this change starts from")
    parser.add_argument(
        "--fallback",
        default=None,
        help="commit to compare when --before is all zeros (a first push)",
    )
    parser.add_argument(
        "--repo", type=Path, default=Path.cwd(), help="repository to inspect (default: .)"
    )
    args = parser.parse_args(list(argv) if argv is not None else None)
    return run(args.repo, args.before, args.fallback)


if __name__ == "__main__":  # pragma: no cover - exercised in a subprocess
    raise SystemExit(main())
