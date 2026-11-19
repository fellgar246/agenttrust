"""Project root discovery and confinement of paths to the project root."""

from __future__ import annotations

from pathlib import Path

import pytest

from agenttrust_core.config import PathCheck, check_project_path, find_project_root
from agenttrust_core.errors import ProjectNotFoundError


@pytest.fixture
def root(tmp_path: Path) -> Path:
    project = tmp_path / "project"
    (project / "fixtures").mkdir(parents=True)
    (project / "agenttrust.yaml").write_text("version: 1\n", encoding="utf-8")
    (project / "fixtures" / "orders.json").write_text("[]", encoding="utf-8")
    return project


def test_find_project_root_from_a_nested_directory(root: Path) -> None:
    nested = root / "suites" / "deep"
    nested.mkdir(parents=True)
    assert find_project_root(nested) == root.resolve()
    assert find_project_root(root / "fixtures" / "orders.json") == root.resolve()


def test_find_project_root_fails_without_manifest(tmp_path: Path) -> None:
    with pytest.raises(ProjectNotFoundError, match=r"agenttrust\.yaml"):
        find_project_root(tmp_path)


def test_relative_path_resolves_against_the_root(root: Path) -> None:
    check = check_project_path(root, "fixtures/orders.json")
    assert check == PathCheck(root.resolve() / "fixtures" / "orders.json")
    assert check_project_path(root, "./fixtures//orders.json").problem is None


def test_paths_are_normalized_to_nfc(root: Path) -> None:
    (root / "fixtures" / "caf\u00e9.json").write_text("{}", encoding="utf-8")
    assert check_project_path(root, "fixtures/cafe\u0301.json").problem is None


@pytest.mark.parametrize(
    "relative", ["../outside.json", "fixtures/../../outside.json", "/etc/hosts"]
)
def test_paths_outside_the_root(root: Path, relative: str) -> None:
    assert check_project_path(root, relative) == PathCheck(None, "outside")


def test_symlink_out_of_the_root_is_outside(root: Path, tmp_path: Path) -> None:
    secret = tmp_path / "secret.json"
    secret.write_text("{}", encoding="utf-8")
    (root / "fixtures" / "link.json").symlink_to(secret)
    (root / "linked-dir").symlink_to(tmp_path, target_is_directory=True)
    assert check_project_path(root, "fixtures/link.json").problem == "outside"
    assert check_project_path(root, "linked-dir/secret.json").problem == "outside"


def test_symlink_inside_the_root_is_allowed(root: Path) -> None:
    (root / "fixtures" / "alias.json").symlink_to(root / "fixtures" / "orders.json")
    assert check_project_path(root, "fixtures/alias.json").problem is None


def test_missing_file_suggests_a_similar_name(root: Path) -> None:
    check = check_project_path(root, "fixtures/ordrs.json")
    assert check == PathCheck(None, "missing", "fixtures/orders.json")


def test_missing_file_without_similar_name(root: Path) -> None:
    assert check_project_path(root, "fixtures/zzz.txt") == PathCheck(None, "missing")
    assert check_project_path(root, "nowhere/orders.json") == PathCheck(None, "missing")


def test_directory_is_not_a_file(root: Path) -> None:
    assert check_project_path(root, "fixtures").problem == "not_a_file"
