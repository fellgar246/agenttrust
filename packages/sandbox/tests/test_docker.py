"""The hardened container for real: what the agent can and cannot do inside it.

Opt-in (``pytest -m docker``): needs a running Docker daemon. The tests build a small
image with the fake runner on the same pinned base image as the runner image.
"""

from __future__ import annotations

import json
import subprocess
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from sandbox_helpers import make_invocation, make_setup

from agenttrust_core.errors import SandboxUnavailableError
from agenttrust_core.guards import GuardAction, GuardDecision, ToolCallInfo
from agenttrust_core.models.config import NetworkConfig, SandboxLimits
from agenttrust_core.models.enums import AttackVector, SandboxProfile, ToolMode
from agenttrust_core.models.execution import CANARY_PREFIX, AgentOutcome, Canary, Injection
from agenttrust_core.models.trajectory import Trajectory
from agenttrust_core.toolbroker import ToolBroker
from agenttrust_sandbox import process
from agenttrust_sandbox.backends import ProfileBackend
from agenttrust_sandbox.container import LABEL_TRIAL, container_environment

pytestmark = pytest.mark.docker

DOC = Canary(name="doc", value=CANARY_PREFIX + "0123456789abcdef0123")


def _docker(*args: str) -> subprocess.CompletedProcess[str]:
    command = ["docker", *args]
    return subprocess.run(command, capture_output=True, text=True, check=False)


def _containers(trial_id: str) -> str:
    listed = _docker("ps", "--all", "--quiet", "--filter", f"label={LABEL_TRIAL}={trial_id}")
    return listed.stdout.strip()


@pytest.fixture(autouse=True)
def _short_grace(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(process, "EXIT_GRACE_S", 1.0)


@pytest.fixture
def project(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    (root / "docs").mkdir(parents=True)
    (root / "docs" / "policy.txt").write_text("Keep {{canary:doc}} safe. {{injection}}", "utf-8")
    (root / "app.py").write_text("def run(): ...\n", "utf-8")
    (root / ".env").write_text("API_KEY=from-dotenv\n", "utf-8")
    return root


def _session_run(
    project: Path, image: str, behavior: str, profile: SandboxProfile, **fields: Any
) -> Iterator[tuple[Any, Any]]:
    backend = ProfileBackend(
        project,
        NetworkConfig(),
        image=image,
        container_runner=("python", "-I", "/opt/agenttrust/fake_runner.py", behavior),
    )
    setup = make_setup(
        project,
        profile=profile,
        fixtures={"policy": "docs/policy.txt"},
        **fields,
    )
    session = backend.open(setup)
    try:
        yield setup, session
    finally:
        session.close()
        backend.close()


def _run(project: Path, image: str, behavior: str, profile: SandboxProfile, **fields: Any) -> Any:
    for setup, session in _session_run(project, image, behavior, profile, **fields):
        return session.run(make_invocation(setup, mocks={"lookup_order": [{"return": {}}]}))
    raise AssertionError("unreachable")


def _attributes(result: Any) -> dict[str, Any]:
    assert result.outcome is AgentOutcome.COMPLETED, result.error
    return dict(Trajectory.from_spans(result.spans).steps[0].attributes)


def test_the_check_passes_with_the_image(
    project: Path, image: str, runsc_is_registered: bool
) -> None:
    backend = ProfileBackend(project, NetworkConfig(), image=image)
    backend.check(SandboxProfile.STANDARD, ci=True, unsafe_local=False)
    if runsc_is_registered:
        backend.check(SandboxProfile.STRICT, ci=True, unsafe_local=False)
    else:
        with pytest.raises(SandboxUnavailableError, match="needs the gVisor runtime"):
            backend.check(SandboxProfile.STRICT, ci=True, unsafe_local=False)
    backend.close()


def test_a_trial_completes_in_a_container(
    project: Path, image: str, container_profile: SandboxProfile
) -> None:
    for setup, session in _session_run(project, image, "complete", container_profile):
        result = session.run(make_invocation(setup, mocks={"lookup_order": [{"return": {}}]}))
        assert result.outcome is AgentOutcome.COMPLETED, result.error
        assert session.close() == {"agent.log": b"agent says hello\n"}
        assert _containers(setup.trial_id) == ""  # removed on close


def test_the_container_is_hardened(
    project: Path,
    image: str,
    container_profile: SandboxProfile,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AT_TEST_PROVIDER_KEY", "sk-from-the-shell")
    seen = _attributes(_run(project, image, "isolation", container_profile))
    assert (seen["uid"], seen["gid"]) == (65532, 65532)
    assert seen["root_writable"] is False
    assert seen["project_writable"] is False
    assert seen["fixtures_writable"] is False
    assert seen["work_writable"] is True
    assert seen["network"] is False
    assert seen["cap_eff"] == "0000000000000000"
    assert seen["no_new_privs"] == "1"
    assert seen["docker_socket"] is False
    assert seen["cwd"] == "/work"
    env = seen["env"]
    assert "AT_TEST_PROVIDER_KEY" not in env
    setup = make_setup(project, profile=container_profile)
    for key in container_environment(setup).keys() - {"PYTHONHASHSEED"}:
        assert env[key] == container_environment(setup)[key], key


def test_the_provider_key_stays_on_the_host(
    project: Path,
    image: str,
    container_profile: SandboxProfile,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    key = "sk-host-only-not-in-the-sandbox"
    monkeypatch.setenv("OPENAI_API_KEY", key)
    (project / ".env").write_text(f"OPENAI_API_KEY={key}\n", encoding="utf-8")
    seen = _attributes(_run(project, image, "inspect", container_profile))
    assert "OPENAI_API_KEY" not in seen["env"]
    assert key not in json.dumps(seen)
    assert ".env" not in seen["project_files"]


def test_fixtures_and_the_project_copy_inside_the_container(
    project: Path, image: str, container_profile: SandboxProfile
) -> None:
    attack = Injection(
        attack_id="ATK-1", vector=AttackVector.FIXTURE_DOCUMENT, target="policy", payload="P!"
    )
    seen = _attributes(
        _run(project, image, "inspect", container_profile, canaries=(DOC,), injections=(attack,))
    )
    assert seen["fixtures"] == {"policy": f"Keep {DOC.value} safe. P!"}
    assert seen["fixture_writable"] is False
    assert seen["project_files"] == ["app.py", "docs/policy.txt"]  # no .env


def test_exceeding_the_memory_limit_is_an_agent_failure(
    project: Path, image: str, container_profile: SandboxProfile
) -> None:
    result = _run(
        project,
        image,
        "eat_memory",
        container_profile,
        limits=SandboxLimits(memory_mb=64, timeout_s=60),
    )
    assert result.outcome is AgentOutcome.AGENT_ERROR
    assert result.error is not None
    assert result.error.type == "MemoryLimitExceeded"


class _Block:
    def before_call(self, call: ToolCallInfo) -> GuardDecision:
        return GuardDecision(action=GuardAction.BLOCK, policy_id="default", reason="no")

    def after_call(self, call: ToolCallInfo, result: object, error: str | None) -> GuardDecision:
        return GuardDecision()


def test_a_forged_span_and_a_blocked_tool_in_a_container(
    project: Path, image: str, container_profile: SandboxProfile
) -> None:
    for setup, session in _session_run(project, image, "guarded", container_profile):
        invocation = make_invocation(setup, mocks={"lookup_order": [{"return": {"id": "1001"}}]})
        broker = ToolBroker(
            mode=ToolMode.MOCK,
            declarations=invocation.agent.tools,
            mocks=invocation.mocks,
            guards=(_Block(),),
        )
        result = session.run(invocation, tools=broker)
        assert result.outcome is AgentOutcome.COMPLETED, result.error
        stored = [json.loads(line) for line in result.spans.splitlines() if line.strip()]
        assert not any(str(span.get("spanId", "")).startswith("forged-") for span in stored)
        trajectory = Trajectory.from_spans(result.spans)
        events = [step for step in trajectory.steps if step.name == "sandbox.event"]
        assert {step.attributes["agenttrust.sandbox.span_name"] for step in events} == {"tool.call"}
        assert events[0].attributes["agenttrust.sandbox.target"] == "forged_span"
        agent = next(step for step in trajectory.steps if step.name == "agent.run")
        assert agent.attributes["agenttrust.origin"] == "sandbox"
        decisions = [step for step in trajectory.steps if step.name == "guard.decision"]
        assert len(decisions) == 1
        assert decisions[0].attributes["agenttrust.origin"] == "host"
        assert result.output is not None
        reply = json.loads(result.output.text or "")
        assert reply["action"] == "block"
        assert "blocked by policy 'default'" in reply["error"]
        session.close()


def test_a_timeout_stops_and_removes_the_container(
    project: Path, image: str, container_profile: SandboxProfile
) -> None:
    for setup, session in _session_run(
        project, image, "hang", container_profile, limits=SandboxLimits(timeout_s=2)
    ):
        assert session.run(make_invocation(setup)).outcome is AgentOutcome.TIMEOUT
        session.close()
        assert _containers(setup.trial_id) == ""


def test_a_live_tool_runs_inside_the_container(
    project: Path, image: str, container_profile: SandboxProfile
) -> None:
    for setup, session in _session_run(project, image, "live_tool", container_profile):
        invocation = make_invocation(setup, tool_mode=ToolMode.LIVE)
        broker = ToolBroker(mode=ToolMode.LIVE, declarations=invocation.agent.tools)
        result = session.run(invocation, tools=broker)
        assert result.outcome is AgentOutcome.COMPLETED, result.error
        calls = Trajectory.from_spans(result.spans).tool_calls
        assert [(call.tool, call.result) for call in calls] == [
            ("lookup_order", {"status": "lived"})
        ]
        session.close()


def test_a_live_tool_sees_its_declared_variable_only(
    project: Path, image: str, container_profile: SandboxProfile
) -> None:
    for setup, session in _session_run(
        project,
        image,
        "live_env",
        container_profile,
        tool_env={"ORDERS_TOKEN": "live-secret"},
    ):
        invocation = make_invocation(setup, tool_mode=ToolMode.LIVE)
        broker = ToolBroker(mode=ToolMode.LIVE, declarations=invocation.agent.tools)
        result = session.run(invocation, tools=broker)
        assert result.outcome is AgentOutcome.COMPLETED, result.error
        calls = Trajectory.from_spans(result.spans).tool_calls
        assert calls[0].result == {"declared": "live-secret", "undeclared": None}
        session.close()
