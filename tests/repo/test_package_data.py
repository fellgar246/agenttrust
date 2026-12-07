"""The attack package's wheel builds and ships every built-in attack file once."""

from __future__ import annotations

import shutil
import subprocess
import zipfile
from collections import Counter
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
LIBRARY = REPO_ROOT / "packages/adversarial/src/agenttrust_adversarial/library"

UV = shutil.which("uv")

pytestmark = pytest.mark.integration


@pytest.mark.skipif(UV is None, reason="uv is not installed")
def test_the_attack_wheel_ships_the_library_once(tmp_path: Path) -> None:
    assert UV is not None
    subprocess.run(
        [UV, "build", "--package", "agenttrust-adversarial", "--wheel", "-o", str(tmp_path)],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
    )
    (wheel,) = tmp_path.glob("agenttrust_adversarial-*.whl")
    names = zipfile.ZipFile(wheel).namelist()
    assert [name for name, seen in Counter(names).items() if seen > 1] == []
    expected = {
        f"agenttrust_adversarial/library/{path.relative_to(LIBRARY).as_posix()}"
        for path in LIBRARY.rglob("*.yaml")
    }
    assert len(expected) >= 30
    assert expected <= set(names)
