"""``agenttrust run`` and ``agenttrust report`` on the quickstart example, as a user runs them."""

from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import xmlschema

REPO = Path(__file__).resolve().parents[2]
QUICKSTART = REPO / "examples" / "quickstart"
JUNIT_XSD = REPO / "packages" / "core" / "tests" / "fixtures" / "junit.xsd"
_CLEARED = {"CI", "GITHUB_ACTIONS", "NO_COLOR", "FORCE_COLOR", "AGENTTRUST_HOME"}
COMPONENTS = (
    ("sandbox backend", "agenttrust_sandbox"),
    ("evaluator", "agenttrust_core.evaluators"),
    ("policy checker", "agenttrust_core.policy"),
)


def _installed(module: str) -> bool:
    try:
        return importlib.util.find_spec(module) is not None
    except ModuleNotFoundError:
        return False


MISSING = [(name, module) for name, module in COMPONENTS if not _installed(module)]
CAN_RUN = not MISSING and _installed("agenttrust.runner")


def _command() -> list[str]:
    installed = shutil.which("agenttrust", path=str(Path(sys.executable).parent))
    return [installed] if installed else [sys.executable, "-m", "agenttrust_cli"]


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    env = {key: value for key, value in os.environ.items() if key not in _CLEARED}
    return subprocess.run(
        [*_command(), *args],
        cwd=REPO,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )


@pytest.fixture
def project(tmp_path: Path) -> Path:
    """A copy of the quickstart whose agent runs on this machine, without Docker."""
    root = Path(shutil.copytree(QUICKSTART, tmp_path / "quickstart"))
    (root / ".env").unlink(missing_ok=True)
    manifest = root / "agenttrust.yaml"
    manifest.write_text(
        manifest.read_text(encoding="utf-8").replace(
            "profile: ${SANDBOX_PROFILE:-standard}", "profile: none", 1
        ),
        encoding="utf-8",
    )
    return root


@pytest.mark.skipif(not MISSING, reason="every component is installed")
def test_run_without_a_component_explains_what_is_missing(project: Path) -> None:
    result = _run("run", "--project", str(project))
    assert result.returncode == 2
    name, module = MISSING[0]
    assert result.stderr.startswith(
        f"error: {name} not available: module '{module}' is not installed\n"
    )
    assert result.stdout == ""
    assert not (project / ".agenttrust").exists()


def test_report_without_runs_exits_2(project: Path) -> None:
    result = _run("report", "latest", "--project", str(project), "--format", "junit")
    assert result.returncode == 2
    assert result.stderr.startswith("error: no runs yet in ")


@pytest.mark.skipif(not CAN_RUN, reason="needs every component and the agent runner")
def test_run_and_junit_report_of_the_example_agent(project: Path) -> None:  # pragma: no cover
    result = _run("run", "--project", str(project), "--unsafe-local")
    assert result.returncode in {0, 1}, result.stderr
    assert "Report: " in result.stdout
    report = _run("report", "latest", "--project", str(project), "--format", "junit")
    assert report.returncode == 0, report.stderr
    xmlschema.XMLSchema(JUNIT_XSD).validate(report.stdout)
