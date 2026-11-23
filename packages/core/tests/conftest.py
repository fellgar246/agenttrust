from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

import pytest
from project_files import ProjectFactory


@pytest.fixture
def make_project(tmp_path: Path) -> ProjectFactory:
    """Write a project into a temporary directory: ``{relative path: content}``."""

    def make(files: Mapping[str, str]) -> Path:
        root = tmp_path / "project"
        for relative, content in files.items():
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        return root

    return make
