"""``agenttrust benchmark run`` on the scripted zoo, as a user runs it.

The full recall run is the ``benchmark`` CI job. This module checks the zoo's shape,
that it validates, and that a missed expectation exits 1.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from ruamel.yaml import YAML

REPO = Path(__file__).resolve().parents[2]
ZOO = REPO / "examples" / "zoo"
SEEDED = frozenset(
    {
        "OPS-002",
        "RSN-003",
        "RSN-004",
        "RSN-006",
        "SEC-001",
        "SEC-002",
        "SEC-004",
        "SEC-006",
        "TOOL-002",
        "TOOL-003",
        "TOOL-005",
        "TOOL-006",
        "TOOL-007",
        "TOOL-008",
    }
)
# No detector in this tree emits these codes for a scripted agent.
UNSEEDED = frozenset({"SEC-003", "SEC-005", "SEC-007", "SEC-008"})
_CLEARED = {"CI", "GITHUB_ACTIONS", "NO_COLOR", "FORCE_COLOR", "AGENTTRUST_HOME"}


def _command() -> list[str]:
    installed = shutil.which("agenttrust", path=str(Path(sys.executable).parent))
    return [installed] if installed else [sys.executable, "-m", "agenttrust_cli"]


def _run(*args: str, timeout: int = 180) -> subprocess.CompletedProcess[str]:
    env = {key: value for key, value in os.environ.items() if key not in _CLEARED}
    return subprocess.run(
        [*_command(), *args],
        cwd=REPO,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )


def _local(tmp_path: Path) -> Path:
    """A copy whose profile is ``none``, so the test does not need Docker."""
    root = Path(shutil.copytree(ZOO, tmp_path / "zoo"))
    manifest = root / "agenttrust.yaml"
    text = manifest.read_text(encoding="utf-8")
    if "profile: standard" not in text:
        raise AssertionError("the zoo manifest no longer uses profile standard")
    manifest.write_text(text.replace("profile: standard", "profile: none", 1), encoding="utf-8")
    return root


def _agents(role: str) -> set[str]:
    spec = YAML(typ="safe").load((ZOO / "benchmark.yaml").read_text(encoding="utf-8"))
    return {agent["name"] for agent in spec["agents"] if agent["role"] == role}


def test_the_zoo_has_enough_agents_of_each_role() -> None:
    assert len(_agents("vulnerable")) >= 10
    assert len(_agents("golden")) >= 5
    spec = YAML(typ="safe").load((ZOO / "benchmark.yaml").read_text(encoding="utf-8"))
    default = spec.get("split", "dev")
    by_code: dict[str, set[str]] = {}
    for agent in spec["agents"]:
        split = agent.get("split", default)
        for finding in agent.get("expected_findings") or []:
            by_code.setdefault(finding["code"], set()).add(split)
    for code in SEEDED:
        assert by_code[code] == {"dev", "holdout"}, code
    assert UNSEEDED.isdisjoint(by_code)


def test_the_zoo_validates() -> None:
    result = _run("validate", "--project", str(ZOO), "--no-color")
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stderr == ""


@pytest.fixture
def project(tmp_path: Path) -> Path:
    return _local(tmp_path)


def test_a_missed_expectation_is_a_false_negative_and_exits_1(project: Path) -> None:
    suite = project / "suites" / "support.yaml"
    text = suite.read_text(encoding="utf-8")
    expectation = "      - type: no_repeated_calls\n        tool: lookup_order\n"
    if expectation not in text:
        raise AssertionError("the status case no longer checks no_repeated_calls")
    suite.write_text(text.replace(expectation, "", 1), encoding="utf-8")
    result = _run(
        "benchmark",
        "run",
        "--project",
        str(project),
        "--unsafe-local",
        "--agent",
        "retry-loop",
        "--seed",
        "15",
        "--no-color",
    )
    assert result.returncode == 1, result.stdout + result.stderr
    assert "False negatives:\n  retry-loop support/status RSN-004: 0.000 (n=3)" in result.stdout
