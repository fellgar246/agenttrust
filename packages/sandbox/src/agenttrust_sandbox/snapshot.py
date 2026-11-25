"""A read-only copy of the project for the agent, without anything it must not see.

The copy leaves out ``.env`` files, version control, the result store, virtual
environments, caches, symbolic links (they could point anywhere on the machine) and
files larger than ``MAX_FILE_BYTES``. One copy serves every trial of a run.
"""

from __future__ import annotations

import os
import shutil
import stat
from collections.abc import Iterable
from fnmatch import fnmatch
from pathlib import Path
from typing import Final

__all__ = [
    "EXCLUDED_NAMES",
    "MAX_FILE_BYTES",
    "make_read_only",
    "remove_tree",
    "snapshot_project",
]

EXCLUDED_NAMES: Final = (
    ".env",
    ".env.*",
    "*.env",
    ".git",
    ".hg",
    ".svn",
    ".agenttrust",
    ".venv",
    "venv",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "node_modules",
)
"""File and directory names never copied, at any depth (shell patterns)."""
MAX_FILE_BYTES: Final = 10 * 1024 * 1024


def _excluded(name: str) -> bool:
    return any(fnmatch(name, pattern) for pattern in EXCLUDED_NAMES)


def snapshot_project(root: Path, dest: Path, *, skip: Iterable[Path] = ()) -> Path:
    """Copy ``root`` into the new directory ``dest`` and make the copy read-only.

    ``skip`` lists more directories to leave out, such as a store set with
    ``AGENTTRUST_HOME`` inside the project.
    """
    root = root.resolve()
    skipped = {path.resolve() for path in skip}
    dest.mkdir(mode=0o700)
    for current, dirs, files in os.walk(root, followlinks=False):
        here = Path(current)
        target = dest / here.relative_to(root)
        dirs[:] = sorted(
            name
            for name in dirs
            if not _excluded(name)
            and not (here / name).is_symlink()
            and (here / name).resolve() not in skipped
        )
        for name in dirs:
            (target / name).mkdir(mode=0o700)
        for name in sorted(files):
            source = here / name
            if _excluded(name):
                continue
            info = source.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FILE_BYTES:
                continue  # links, sockets, devices and big files stay out
            shutil.copyfile(source, target / name, follow_symlinks=False)
    make_read_only(dest)
    return dest


def make_read_only(root: Path) -> None:
    """Files ``0444`` and directories ``0555`` under ``root`` (``root`` included)."""
    for current, dirs, files in os.walk(root, topdown=False):
        for name in files:
            (Path(current) / name).chmod(0o444)
        for name in dirs:
            (Path(current) / name).chmod(0o555)
    root.chmod(0o555)


def remove_tree(root: Path) -> None:
    """Delete ``root`` even when it was made read-only. Missing is fine."""
    if not root.exists():
        return
    for current, dirs, _ in os.walk(root):
        Path(current).chmod(0o700)
        for name in dirs:
            path = Path(current) / name
            if not path.is_symlink():
                path.chmod(0o700)
    shutil.rmtree(root, ignore_errors=True)
