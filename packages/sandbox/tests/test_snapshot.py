"""The read-only project copy and the trial workspace helpers."""

from __future__ import annotations

from pathlib import Path

import pytest
from sandbox_helpers import make_setup

from agenttrust_sandbox import workspace
from agenttrust_sandbox.snapshot import make_read_only, remove_tree, snapshot_project
from agenttrust_sandbox.workspace import prepare_workspace


def test_remove_tree_handles_read_only_trees_links_and_missing_paths(tmp_path: Path) -> None:
    root = tmp_path / "tree"
    (root / "a" / "b").mkdir(parents=True)
    (root / "a" / "b" / "file.txt").write_text("x", "utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    (root / "a" / "link").symlink_to(outside)
    make_read_only(root)
    remove_tree(root)
    assert not root.exists()
    assert outside.exists()  # a link is removed, never followed
    remove_tree(root)  # already gone


def test_the_store_set_inside_the_project_is_skipped(tmp_path: Path) -> None:
    project = tmp_path / "project"
    (project / "results").mkdir(parents=True)
    (project / "results" / "LAYOUT").write_text("1\n", "utf-8")
    (project / "app.py").write_text("print()\n", "utf-8")
    copy = snapshot_project(project, tmp_path / "copy", skip=(project / "results",))
    assert sorted(p.name for p in copy.iterdir()) == ["app.py"]
    assert (copy / "app.py").stat().st_mode & 0o777 == 0o444
    remove_tree(copy)


def test_large_text_fixtures_are_copied_without_markers_filled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "big.txt").write_text("{{canary:doc}}" + "x" * 100, "utf-8")
    monkeypatch.setattr(workspace, "MAX_SCANNED_FIXTURE_BYTES", 50)
    setup = make_setup(tmp_path, fixtures={"big": "big.txt"})
    placed = prepare_workspace(setup, tmp_path / "work")
    copied = placed.root / placed.fixtures["big"]
    assert copied.read_text("utf-8").startswith("{{canary:doc}}")
    remove_tree(placed.root)
