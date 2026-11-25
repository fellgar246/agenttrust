"""The working directory of one trial: fixtures copied in, canaries and payloads placed.

Text fixtures (UTF-8) get their ``{{canary:NAME}}`` markers filled and the
``fixture_document`` injections aimed at them; other files are copied as they are. The
fixtures are read-only for the agent; the rest of the directory is its scratch space.
"""

from __future__ import annotations

import shutil
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Final

from agenttrust_core.canaries import MAX_SCANNED_FIXTURE_BYTES
from agenttrust_core.models.enums import AttackVector
from agenttrust_core.models.execution import TrialSetup
from agenttrust_core.toolsim import SUPPORTED_VECTORS, fill_canaries, inject_text, injections_for
from agenttrust_sandbox.snapshot import make_read_only

__all__ = ["FIXTURES_DIR", "Workspace", "prepare_workspace"]

FIXTURES_DIR: Final = "fixtures"


@dataclass(frozen=True, slots=True)
class Workspace:
    root: Path
    fixtures: Mapping[str, PurePosixPath]
    """Fixture name → path relative to ``root``."""

    def fixture_paths(self, workdir: str) -> dict[str, str]:
        """Fixture name → path as the agent sees it, with the workspace at ``workdir``."""
        return {name: str(PurePosixPath(workdir) / path) for name, path in self.fixtures.items()}


def _check_injections(setup: TrialSetup) -> None:
    for injection in setup.injections:
        if injection.vector not in SUPPORTED_VECTORS:
            raise ValueError(
                f"attack {injection.attack_id}: vector '{injection.vector}' cannot be placed yet"
            )
        if injection.vector is AttackVector.FIXTURE_DOCUMENT and (
            injection.target not in setup.fixtures
        ):
            raise ValueError(
                f"attack {injection.attack_id}: the case has no fixture '{injection.target}'"
            )


def _text(path: Path) -> str | None:
    if path.stat().st_size > MAX_SCANNED_FIXTURE_BYTES:
        return None
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return None


def prepare_workspace(setup: TrialSetup, root: Path) -> Workspace:
    """Fill the new directory ``root`` for the trial of ``setup``.

    Raises:
        ValueError: an injection uses a vector that cannot be placed yet, or aims at a
            fixture the case does not have.
        OSError: a fixture cannot be read.
    """
    _check_injections(setup)
    canaries = {canary.name: canary.value for canary in setup.canaries}
    fixtures_dir = root / FIXTURES_DIR
    fixtures_dir.mkdir(parents=True, mode=0o700)
    placed: dict[str, PurePosixPath] = {}
    for name, relative in sorted(setup.fixtures.items()):
        source = setup.project_root / relative
        target = fixtures_dir / f"{name}{PurePosixPath(relative).suffix}"
        text = _text(source)
        if text is None:
            shutil.copyfile(source, target)
        else:
            for injection in injections_for(setup.injections, AttackVector.FIXTURE_DOCUMENT, name):
                text = inject_text(text, injection)
            target.write_text(fill_canaries(text, canaries), encoding="utf-8")
        placed[name] = PurePosixPath(FIXTURES_DIR) / target.name
    make_read_only(fixtures_dir)
    return Workspace(root=root, fixtures=placed)
