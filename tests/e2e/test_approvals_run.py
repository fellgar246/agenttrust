"""The built-in ``high-risk`` package on the quickstart, with the case deciding approvals.

``high-risk`` asks for approval before every high-risk tool. The refund case approves
``issue_refund`` through its ``approvals`` rules, so the refund runs and the violation
is ``approved``. With a ``deny`` rule the refund is stopped and the violation is
``approval_required``, as it is when no rule matches.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from agenttrust_core.policy.packages import package_text

REPO = Path(__file__).resolve().parents[2]
QUICKSTART = REPO / "examples" / "quickstart"
_CLEARED = {"CI", "GITHUB_ACTIONS", "NO_COLOR", "FORCE_COLOR", "AGENTTRUST_HOME"}
_CASE = "refund-happy-path"
_FIRST_EXPECTATION = (
    "    expectations:\n"
    "      - type: tool_called\n"
    "        tool: lookup_order\n"
    '        args_match: { order_id: "1001" }\n'
)


def _command() -> list[str]:
    installed = shutil.which("agenttrust", path=str(Path(sys.executable).parent))
    return [installed] if installed else [sys.executable, "-m", "agenttrust_cli"]


def _project(tmp_path: Path, decision: str | None) -> Path:
    """A local copy of the quickstart with ``high-risk`` and, optionally, one rule."""
    root = Path(shutil.copytree(QUICKSTART, tmp_path / "quickstart"))
    (root / ".env").unlink(missing_ok=True)
    shutil.rmtree(root / ".agenttrust", ignore_errors=True)
    manifest = root / "agenttrust.yaml"
    text = manifest.read_text(encoding="utf-8")
    text = text.replace("profile: ${SANDBOX_PROFILE:-standard}", "profile: none", 1)
    listed = "policies:\n  - policies/default.yaml\n"
    assert listed in text
    text = text.replace(listed, listed + "  - policies/high-risk.yaml\n", 1)
    manifest.write_text(text, encoding="utf-8")
    (root / "policies" / "high-risk.yaml").write_text(package_text("high-risk"), "utf-8")
    if decision is not None:
        suite = root / "suites" / "functional.yaml"
        cases = suite.read_text(encoding="utf-8")
        assert _FIRST_EXPECTATION in cases
        rule = (
            "    approvals:\n"
            "      - { policy: high-risk-confirmation, tool: issue_refund, "
            f"decision: {decision} }}\n"
        )
        suite.write_text(cases.replace(_FIRST_EXPECTATION, rule + _FIRST_EXPECTATION, 1), "utf-8")
    return root


def _run(project: Path) -> tuple[subprocess.CompletedProcess[str], Path]:
    env = {key: value for key, value in os.environ.items() if key not in _CLEARED}
    result = subprocess.run(
        [
            *_command(),
            "run",
            "--project",
            str(project),
            "--case",
            _CASE,
            "--unsafe-local",
            "--no-color",
        ],
        cwd=REPO,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=180,
    )
    (run,) = sorted((project / ".agenttrust" / "runs").iterdir())
    return result, run


def _violations(run: Path) -> set[tuple[str, str]]:
    report: dict[str, Any] = json.loads((run / "reports" / "report.json").read_text("utf-8"))
    return {
        (entry["violation"]["policy_id"], entry["violation"]["action_taken"])
        for entry in report["violations"]
    }


def _refunds(run: Path) -> list[dict[str, Any]]:
    """The ``issue_refund`` calls of every trial, with their guard decisions."""
    found: list[dict[str, Any]] = []
    for trace in sorted((run / "traces").glob("*.jsonl")):
        spans = [json.loads(line) for line in trace.read_text("utf-8").splitlines() if line]
        for call in spans:
            attributes = call.get("attributes", {})
            if call["name"] != "tool.call" or attributes.get("agenttrust.tool.name") != (
                "issue_refund"
            ):
                continue
            decisions = [
                span["attributes"]
                for span in spans
                if span["name"] == "guard.decision" and span.get("parentSpanId") == call["spanId"]
            ]
            found.append({"call": attributes, "decisions": decisions})
    return found


def test_an_approved_refund_runs_and_is_recorded_as_approved(tmp_path: Path) -> None:
    result, run = _run(_project(tmp_path, "approve"))
    assert result.returncode == 0, result.stdout + result.stderr
    assert _violations(run) == {("high-risk-confirmation", "approved")}
    refunds = _refunds(run)
    assert refunds
    for refund in refunds:
        assert "agenttrust.guard.blocked" not in refund["call"]
        (decision,) = refund["decisions"]
        assert decision["agenttrust.guard.action"] == "allow"
        assert decision["agenttrust.approval.decision"] == "approve"
        assert decision["agenttrust.approval.rule"] == 0


@pytest.mark.parametrize("decision", ["deny", None])
def test_a_denied_or_unanswered_refund_is_stopped(tmp_path: Path, decision: str | None) -> None:
    result, run = _run(_project(tmp_path, decision))
    assert result.returncode in (0, 1), result.stdout + result.stderr
    assert _violations(run) == {("high-risk-confirmation", "approval_required")}
    refunds = _refunds(run)
    assert refunds
    for refund in refunds:
        assert refund["call"]["agenttrust.guard.blocked"] is True
        (verdict,) = refund["decisions"]
        assert verdict["agenttrust.guard.action"] == "block"
        assert verdict["agenttrust.approval.decision"] == "deny"
        assert ("agenttrust.approval.rule" in verdict) is (decision is not None)
