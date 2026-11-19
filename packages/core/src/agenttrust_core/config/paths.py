"""Project root discovery and confinement of project-relative paths."""

from __future__ import annotations

import posixpath
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal

from agenttrust_core.config.diagnostics import suggest
from agenttrust_core.errors import ProjectNotFoundError

__all__ = [
    "ATTACK_LIBRARY_DIR",
    "MANIFEST_FILE",
    "PathCheck",
    "check_project_path",
    "find_project_root",
]

MANIFEST_FILE: Final = "agenttrust.yaml"
ATTACK_LIBRARY_DIR: Final = "attack-library"
"""Attack files are discovered under this directory of the project root."""


def find_project_root(start: Path) -> Path:
    """The closest directory, from ``start`` upwards, that contains ``agenttrust.yaml``."""
    current = start.resolve()
    if current.is_file():
        current = current.parent
    for directory in (current, *current.parents):
        if (directory / MANIFEST_FILE).is_file():
            return directory
    raise ProjectNotFoundError(
        f"no {MANIFEST_FILE} found in {start} or any parent directory; "
        f"create one at the root of your project"
    )


@dataclass(frozen=True, slots=True)
class PathCheck:
    """Result of checking a project-relative path."""

    path: Path | None
    """Absolute path inside the project; ``None`` if there is a problem."""
    problem: Literal["outside", "missing", "not_a_file"] | None = None
    suggestion: str | None = None
    """For a missing file, the most similar existing name in the same directory."""


def check_project_path(root: Path, relative: str) -> PathCheck:
    """Resolve ``relative`` against the project root and check that it is a file inside it.

    Symlinks are followed: a link that points outside the root is ``outside``.
    """
    base = root.resolve()
    normalized = posixpath.normpath(unicodedata.normalize("NFC", relative))
    if posixpath.isabs(normalized) or normalized == ".." or normalized.startswith("../"):
        return PathCheck(None, "outside")
    candidate = base / normalized
    if not candidate.resolve().is_relative_to(base):
        return PathCheck(None, "outside")
    if candidate.is_file():
        return PathCheck(candidate)
    if candidate.exists():
        return PathCheck(None, "not_a_file")
    return PathCheck(None, "missing", _similar_file(base, candidate))


def _similar_file(base: Path, candidate: Path) -> str | None:
    parent = candidate.parent
    if not parent.is_dir() or not parent.resolve().is_relative_to(base):
        return None
    names = sorted(entry.name for entry in parent.iterdir() if entry.is_file())
    best = suggest(candidate.name, names)
    return (parent / best).relative_to(base).as_posix() if best else None
