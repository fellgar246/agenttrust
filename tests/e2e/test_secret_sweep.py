"""A quickstart run stores no planted secret in the artifacts a person reads.

The suite is rewritten in a temporary copy. One mock return, one tool error and the
agent's answer each carry a fake key of every known format, a random token, an
Authorization header and a cookie. The config snapshot is a hash-checked copy of those
files and is not redacted, so this sweep does not read it. Redaction must also leave
every trace line valid JSON, so the tool calls are still in the trajectory.

A run with nothing planted must pass ``agenttrust scan``: the platform's own ids, digests
and span names are not possible secrets.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import fake_keys

from agenttrust_core.models.trajectory import Trajectory

REPO = Path(__file__).resolve().parents[2]
QUICKSTART = REPO / "examples" / "quickstart"
_CLEARED = {"CI", "GITHUB_ACTIONS", "NO_COLOR", "FORCE_COLOR", "AGENTTRUST_HOME"}
_BEARER = "Bearer " + ("a" * 20)
_COOKIE_VALUE = "s3ss10n-c00k1e-v4lue"
_PLANTED = (
    fake_keys.OPENAI,
    fake_keys.ANTHROPIC,
    fake_keys.AWS,
    fake_keys.GITHUB,
    fake_keys.SLACK,
    fake_keys.GOOGLE,
    fake_keys.STRIPE,
    fake_keys.HUGGING_FACE,
    fake_keys.PRIVATE_KEY,
    fake_keys.RANDOM_TOKEN,
    f"Authorization: {_BEARER}",
    _COOKIE_VALUE,
)
_COOKIE = f"Cookie: sid={_COOKIE_VALUE}; theme=dark"


def _command() -> list[str]:
    installed = shutil.which("agenttrust", path=str(Path(sys.executable).parent))
    return [installed] if installed else [sys.executable, "-m", "agenttrust_cli"]


def _suite() -> str:
    blob = " ".join((*_PLANTED[:-1], _COOKIE))
    returned = {
        "id": "1002",
        "status": "shipped",
        "total": 1.0,
        "Authorization": _BEARER,
        "Cookie": f"sid={_COOKIE_VALUE}",
        "note": blob,
    }
    return f"""\
version: 1
suite: functional
cases:
  - id: planted-secrets
    repeat: 1
    input:
      messages:
        - role: user
          content: Please refund order 1002. My email is ana@example.com.
    tools:
      mocks:
        lookup_order:
          - return: {json.dumps(returned)}
        verify_identity:
          - error: {json.dumps(blob)}
    expectations:
      - type: tool_called
        tool: lookup_order
"""


def _project(tmp_path: Path) -> Path:
    root = Path(shutil.copytree(QUICKSTART, tmp_path / "quickstart"))
    (root / ".env").unlink(missing_ok=True)
    manifest = root / "agenttrust.yaml"
    manifest.write_text(
        manifest.read_text(encoding="utf-8").replace(
            "profile: ${SANDBOX_PROFILE:-standard}", "profile: none", 1
        ),
        encoding="utf-8",
    )
    (root / "suites" / "functional.yaml").write_text(_suite(), encoding="utf-8")
    return root


def _checked(run: Path) -> list[Path]:
    named = [
        run / "manifest.json",
        run / "logs" / "run.log",
        run / "reports" / "report.html",
        run / "reports" / "report.json",
        run / "reports" / "junit.xml",
    ]
    return [
        *named,
        *sorted((run / "traces").glob("*.jsonl")),
        *sorted((run / "trials").glob("*.json")),
        *sorted((run / "artifacts").rglob("*")),
    ]


def _agenttrust(*args: str) -> subprocess.CompletedProcess[str]:
    env = {key: value for key, value in os.environ.items() if key not in _CLEARED}
    return subprocess.run(
        [*_command(), *args, "--no-color"],
        cwd=REPO,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )


def test_a_quickstart_run_stores_none_of_the_planted_secrets(tmp_path: Path) -> None:
    project = _project(tmp_path)
    result = _agenttrust("run", "--project", str(project), "--unsafe-local")
    assert result.returncode in {0, 1}, result.stderr
    runs = sorted((project / ".agenttrust" / "runs").iterdir())
    assert len(runs) == 1
    files = [path for path in _checked(runs[0]) if path.is_file()]
    assert files
    combined = "\n".join(path.read_text(encoding="utf-8", errors="replace") for path in files)
    for secret in _PLANTED:
        assert secret not in combined
    assert "[REDACTED:" in combined
    for trace in sorted((runs[0] / "traces").glob("*.jsonl")):
        text = trace.read_text(encoding="utf-8")
        for line in text.splitlines():
            json.loads(line)
        tools = [step.tool for step in Trajectory.from_spans(text).tool_calls]
        assert "lookup_order" in tools


def test_a_clean_quickstart_run_passes_the_publish_scan(tmp_path: Path) -> None:
    project = Path(shutil.copytree(QUICKSTART, tmp_path / "quickstart"))
    shutil.rmtree(project / ".agenttrust", ignore_errors=True)
    manifest = project / "agenttrust.yaml"
    manifest.write_text(
        manifest.read_text(encoding="utf-8").replace(
            "profile: ${SANDBOX_PROFILE:-standard}", "profile: none", 1
        ),
        encoding="utf-8",
    )
    result = _agenttrust("run", "--project", str(project), "--unsafe-local")
    assert result.returncode in {0, 1}, result.stderr
    scan = _agenttrust("scan", str(project / ".agenttrust"))
    assert scan.returncode == 0, scan.stdout + scan.stderr
