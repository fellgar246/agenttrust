"""The agenttrust-core wheel ships the published-results directory."""

from __future__ import annotations

import shutil
import subprocess
import zipfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
PACKAGED = REPO / "packages/core/src/agenttrust_core/benchmark/results"
UV = shutil.which("uv")

pytestmark = pytest.mark.integration


@pytest.mark.skipif(UV is None, reason="uv is not installed")
def test_the_core_wheel_ships_the_packaged_results(tmp_path: Path) -> None:
    assert UV is not None
    subprocess.run(
        [UV, "build", "--package", "agenttrust-core", "--wheel", "-o", str(tmp_path)],
        cwd=REPO,
        check=True,
        capture_output=True,
    )
    (wheel,) = tmp_path.glob("agenttrust_core-*.whl")
    archive = zipfile.ZipFile(wheel)
    names = set(archive.namelist())
    assert "agenttrust_core/benchmark/results/__init__.py" in names
    for path in PACKAGED.glob("*.json"):
        archived = f"agenttrust_core/benchmark/results/{path.name}"
        assert archived in names
        assert archive.read(archived) == path.read_bytes()
