"""The runner protocol from the sandbox side: outcomes, limits, time and teardown."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import threading
import time
from contextlib import suppress
from pathlib import Path

import pytest
from sandbox_helpers import make_invocation, make_setup, runner

from agenttrust_core.errors import CassetteMissError, ModelProviderError
from agenttrust_core.evaluators.base import TrialView
from agenttrust_core.evaluators.trajectory import ToolCalled
from agenttrust_core.guards import GuardAction, GuardDecision, ToolCallInfo
from agenttrust_core.llm.budget import TrialModels
from agenttrust_core.models.config import SandboxLimits
from agenttrust_core.models.config.suite import ToolCalledExpectation
from agenttrust_core.models.domain import ErrorInfo, TestCase, TokenUsage
from agenttrust_core.models.enums import SandboxProfile, ToolMode
from agenttrust_core.models.execution import (
    AgentOutcome,
    AgentResult,
    AuditMessage,
    RunnerRequest,
    ToolReplyMessage,
    ToolRequestMessage,
)
from agenttrust_core.models.llm import ChatMessage, ModelRequest, ModelResponse
from agenttrust_core.models.trajectory import Step, Trajectory
from agenttrust_core.toolbroker import ToolBroker
from agenttrust_core.tracing.spans import RESERVED_SPAN_NAMES, hex_digest
from agenttrust_sandbox import process as process_module
from agenttrust_sandbox.process import RunnerProcess


@pytest.fixture(autouse=True)
def _short_grace(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(process_module, "EXIT_GRACE_S", 0.3)


def _signal(pid: int, signum: int) -> None:
    with suppress(ProcessLookupError, PermissionError):
        os.killpg(pid, signum)


def _spawn(behavior: str, **options: object) -> tuple[RunnerProcess, subprocess.Popen[bytes]]:
    process = subprocess.Popen(
        runner(behavior),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        process_group=0,
    )
    proc = RunnerProcess(
        process,
        terminate=lambda: _signal(process.pid, signal.SIGTERM),
        kill=lambda: _signal(process.pid, signal.SIGKILL),
        **options,  # type: ignore[arg-type]
    )
    return proc, process


def _request(tmp_path: Path, **mocks: object) -> RunnerRequest:
    setup = make_setup(tmp_path)
    return RunnerRequest(
        invocation=make_invocation(setup, mocks=mocks),  # type: ignore[arg-type]
        workdir=str(tmp_path),
    )


def _run(tmp_path: Path, behavior: str, timeout_s: float = 10, **options: object) -> AgentResult:
    proc, _ = _spawn(behavior, **options)
    try:
        return proc.run(_request(tmp_path), timeout_s)
    finally:
        proc.end()


def _gone(pid: int, within_s: float = 3.0) -> bool:
    deadline = time.monotonic() + within_s
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        time.sleep(0.05)
    return False


# ---------------------------------------------------------------- outcomes


def test_a_completed_run(tmp_path: Path) -> None:
    proc, process = _spawn("complete")
    request = _request(tmp_path, lookup_order=[{"return": {"id": "1001"}}])
    broker = ToolBroker(
        mode=ToolMode.MOCK,
        declarations=request.invocation.agent.tools,
        mocks=request.invocation.mocks,
    )
    result = proc.run(request, 10, tools=broker)
    assert result.outcome is AgentOutcome.COMPLETED
    assert result.output is not None
    assert result.output.text == "Done."
    assert (result.tokens.input_tokens, result.tokens.output_tokens) == (3, 2)
    calls = Trajectory.from_spans(result.spans).tool_calls
    assert [(c.tool, c.args, c.result) for c in calls] == [
        ("lookup_order", {"order_id": "1001"}, {"id": "1001"})
    ]
    recorded = [json.loads(line) for line in result.spans.splitlines()]
    (tool_span,) = [span for span in recorded if span["name"] == "tool.call"]
    assert tool_span["attributes"]["agenttrust.origin"] == "host"
    assert tool_span["parentSpanId"] == "s1"
    assert tool_span["spanId"] == hex_digest(f"{request.invocation.trial_id}:host:0", 16)
    assert result.latency_ms >= 0
    assert process.poll() is not None  # the runner exited after its result
    assert proc.log() == b"agent says hello\n"


def test_the_runner_reports_agent_errors(tmp_path: Path) -> None:
    result = _run(tmp_path, "agent_error")
    assert result.outcome is AgentOutcome.AGENT_ERROR
    assert result.error == ErrorInfo(type="KeyError", message="order")


@pytest.mark.parametrize(
    ("behavior", "message"),
    [
        ("crash_before_ready", "the runner exited with code 3 before it was ready"),
        ("invalid_before_ready", "the runner broke the protocol before it was ready"),
    ],
)
def test_failures_before_ready_are_the_platforms(
    tmp_path: Path, behavior: str, message: str
) -> None:
    result = _run(tmp_path, behavior)
    assert result.outcome is AgentOutcome.INFRA_ERROR
    assert result.error is not None
    assert (result.error.type, result.error.message, result.error.retryable) == (
        "RunnerStartError",
        message,
        True,
    )


def test_a_runner_that_died_before_its_request(tmp_path: Path) -> None:
    proc, process = _spawn("crash_before_ready")
    process.wait()  # writing the request now fails with a broken pipe
    result = proc.run(_request(tmp_path), 10)
    assert result.outcome is AgentOutcome.INFRA_ERROR


def test_a_runner_that_is_never_ready_is_the_platforms(tmp_path: Path) -> None:
    result = _run(tmp_path, "hang_before_ready", timeout_s=0.5)
    assert result.outcome is AgentOutcome.INFRA_ERROR
    assert result.error is not None
    assert result.error.message == "the runner was not ready within 0.5 s"


def test_an_agent_process_that_exits_without_a_result(tmp_path: Path) -> None:
    result = _run(tmp_path, "crash_after_ready")
    assert result.outcome is AgentOutcome.AGENT_ERROR
    assert result.error is not None
    assert (result.error.type, result.error.code) == (
        "AgentProcessExited",
        "sandbox.AgentProcessExited",
    )
    assert "code 4" in result.error.message
    assert [s.name for s in Trajectory.from_spans(result.spans).steps] == ["agent.run"]


def test_the_backend_can_explain_an_exit(tmp_path: Path) -> None:
    oom = ErrorInfo(type="MemoryLimitExceeded", message="the agent used more than 64 MB")
    seen: list[int | None] = []

    def classify(code: int | None) -> ErrorInfo | None:
        seen.append(code)
        return oom

    assert _run(tmp_path, "crash_after_ready", classify_exit=classify).error == oom
    assert seen == [4]
    default = _run(tmp_path, "crash_after_ready", classify_exit=lambda code: None)
    assert default.error is not None
    assert default.error.type == "AgentProcessExited"


def test_an_agent_process_that_closes_its_output_early(tmp_path: Path) -> None:
    result = _run(tmp_path, "close_output")
    assert result.outcome is AgentOutcome.AGENT_ERROR
    assert result.error is not None
    assert result.error.message == "the agent process closed its output early"


@pytest.mark.parametrize("behavior", ["invalid_after_ready", "too_long", "double_ready"])
def test_protocol_violations_after_ready_are_the_agents(tmp_path: Path, behavior: str) -> None:
    result = _run(tmp_path, behavior)
    assert result.outcome is AgentOutcome.AGENT_ERROR
    assert result.error is not None
    assert result.error.type == "ProtocolError"


def test_blank_lines_are_ignored(tmp_path: Path) -> None:
    assert _run(tmp_path, "blank_lines").outcome is AgentOutcome.COMPLETED


# ---------------------------------------------------------------- time and teardown


class _RecordingClock:
    """``time.monotonic`` that remembers when ``run`` started and when ``ready`` arrived.

    The first reading on the test's thread is the start of ``run``; the first reading on
    another thread is the message reader stamping the runner's first line, ``ready``.
    """

    def __init__(self) -> None:
        self._caller = threading.get_ident()
        self.started: float | None = None
        self.ready_at: float | None = None

    def __call__(self) -> float:
        now = time.monotonic()
        if threading.get_ident() == self._caller:
            self.started = now if self.started is None else self.started
        elif self.ready_at is None:
            self.ready_at = now
        return now


def test_a_timeout_keeps_the_partial_trace(tmp_path: Path) -> None:
    clock = _RecordingClock()
    # The limit includes the runner's startup, which can take most of a second on a
    # busy CI machine; 2 s leaves room for it before the agent hangs.
    result = _run(tmp_path, "hang", timeout_s=2.0, clock=clock)
    assert result.outcome is AgentOutcome.TIMEOUT
    assert result.error is not None
    assert result.error.message == "the trial took longer than 2 s"
    steps = Trajectory.from_spans(result.spans).steps
    by_name = {step.name: step for step in steps}
    assert set(by_name) == {"agent.run", "sandbox.event"}
    assert by_name["sandbox.event"].attributes["agenttrust.sandbox.target"] == "time"
    assert by_name["sandbox.event"].attributes["agenttrust.origin"] == "host"
    # The time limit counts from the start of the run, startup included; the latency
    # counts from ``ready``. So it covers at least the time from ``ready`` to the deadline.
    assert clock.started is not None
    assert clock.ready_at is not None
    assert result.latency_ms >= round((clock.started + 2.0 - clock.ready_at) * 1000)


def test_a_timeout_ends_every_process_the_agent_started(tmp_path: Path) -> None:
    proc, process = _spawn("children")
    result = proc.run(_request(tmp_path), 1.0)
    steps = Trajectory.from_spans(result.spans).steps
    child = next(step for step in steps if step.name == "agent.run").attributes["child"]
    proc.end()
    assert isinstance(child, int)
    assert process.poll() is not None
    assert _gone(child)


def test_a_runner_that_ignores_sigterm_is_killed(tmp_path: Path) -> None:
    proc, process = _spawn("ignore_term")
    assert proc.run(_request(tmp_path), 0.5).outcome is AgentOutcome.TIMEOUT
    assert process.returncode == -signal.SIGKILL
    proc.end()  # idempotent


def test_a_runner_that_lingers_after_its_result_is_ended(tmp_path: Path) -> None:
    proc, process = _spawn("linger")
    assert proc.run(_request(tmp_path), 10).outcome is AgentOutcome.COMPLETED
    assert process.poll() is not None


# ---------------------------------------------------------------- limits


def test_spans_beyond_the_limit_are_dropped_with_a_marker(tmp_path: Path) -> None:
    result = _run(tmp_path, "flood", max_trace_bytes=2_000)
    assert result.outcome is AgentOutcome.COMPLETED
    lines = result.spans.splitlines()
    (marker,) = [json.loads(line) for line in lines if '"sandbox.event"' in line]
    assert marker["attributes"]["agenttrust.sandbox.target"] == "spans"
    assert marker["attributes"]["agenttrust.origin"] == "host"
    runner_lines = [line for line in lines if '"sandbox.event"' not in line]
    assert sum(len(line) + 1 for line in runner_lines) <= 2_000


def _mock_broker(request: RunnerRequest) -> ToolBroker:
    return ToolBroker(
        mode=ToolMode.MOCK,
        declarations=request.invocation.agent.tools,
        mocks=request.invocation.mocks,
    )


def test_a_flood_of_agent_spans_cannot_hide_a_tool_call(tmp_path: Path) -> None:
    proc, _ = _spawn("flood_then_tool", max_trace_bytes=2_000)
    request = _request(tmp_path, lookup_order=[{"return": {"id": "1001"}}])
    try:
        result = proc.run(request, 10, tools=_mock_broker(request))
    finally:
        proc.end()
    assert result.output is not None
    assert json.loads(result.output.text)["action"] == "answer"
    calls = Trajectory.from_spans(result.spans).tool_calls
    assert [(call.tool, call.result) for call in calls] == [("lookup_order", {"id": "1001"})]
    first = json.loads(result.spans.splitlines()[0])
    assert first["attributes"]["agenttrust.origin"] == "host"  # a later cut keeps it


def test_once_the_host_trace_is_full_no_call_is_served(tmp_path: Path) -> None:
    proc, _ = _spawn("tool_flood", max_trace_bytes=3_000)
    request = _request(tmp_path, lookup_order=[{"return": {"id": "1001"}}])
    try:
        result = proc.run(request, 10, tools=_mock_broker(request))
    finally:
        proc.end()
    assert result.output is not None
    seen = json.loads(result.output.text)
    actions = seen["actions"]
    served = actions.index("block")
    assert 0 < served < len(actions)
    assert set(actions[served:]) == {"block"}
    assert seen["model"]["error"]["type"] == "TraceFull"
    assert seen["model"]["error"]["code"] == "sandbox.trace_full"
    # Every call the host answered is in the trace, and the trace says why it stopped.
    assert len(Trajectory.from_spans(result.spans).tool_calls) == served
    events = [
        json.loads(line)["attributes"]["agenttrust.sandbox.target"]
        for line in result.spans.splitlines()
        if '"sandbox.event"' in line
    ]
    assert events == ["host_spans"]


def test_the_agent_log_is_capped(tmp_path: Path) -> None:
    proc, _ = _spawn("log_flood", max_log_bytes=1_000)
    assert proc.run(_request(tmp_path), 10).outcome is AgentOutcome.COMPLETED
    log = proc.log()
    assert log.startswith(b"x" * 1_000)
    assert log.endswith(b"\n[agenttrust: 299000 bytes dropped]\n")


def test_a_process_without_pipes_is_refused() -> None:
    process = subprocess.Popen(runner("complete"), stdout=subprocess.PIPE)
    try:
        with pytest.raises(ValueError, match="needs pipes"):
            RunnerProcess(process, terminate=process.terminate, kill=process.kill)
    finally:
        process.kill()
        process.wait()
        assert process.stdout is not None
        process.stdout.close()


# ---------------------------------------------------------------- model calls


def _echo(request: ModelRequest) -> ModelResponse:
    return ModelResponse(
        message=ChatMessage(role="assistant", content=f"echo: {request.messages[-1].content}"),
        finish_reason="stop",
        usage=TokenUsage(input_tokens=3, output_tokens=2),
        source="replay",
    )


def _ask(tmp_path: Path, models: object) -> str | None:
    proc, _ = _spawn("ask_model")
    try:
        result = proc.run(_request(tmp_path), 10, models)  # type: ignore[arg-type]
    finally:
        proc.end()
    assert result.outcome is AgentOutcome.COMPLETED, result.error
    assert result.output is not None
    return result.output.text


def test_a_spent_model_budget_fails_the_call_and_is_recorded_once(tmp_path: Path) -> None:
    budget = TrialModels(_echo, SandboxLimits(model_calls=1))
    proc, _ = _spawn("budget")
    try:
        result = proc.run(_request(tmp_path), 10, budget)
    finally:
        proc.end()
    assert result.outcome is AgentOutcome.COMPLETED, result.error
    assert result.output is not None
    assert result.output.text == "echo: 1 ModelBudgetExceeded ModelBudgetExceeded"
    stored = [json.loads(line) for line in result.spans.splitlines()]
    calls = [span for span in stored if span["name"] == "llm.call"]
    failed = [span for span in calls if span["status"]["code"] == 2]
    assert len(failed) == 2
    assert {span["attributes"]["agenttrust.llm.error"] for span in failed} == {
        "llm.budget_exceeded"
    }
    events = [span for span in stored if span["name"] == "sandbox.event"]
    assert len(events) == 1
    assert events[0]["attributes"]["agenttrust.sandbox.kind"] == "resource"
    assert events[0]["attributes"]["agenttrust.sandbox.target"] == "model"
    assert events[0]["attributes"]["agenttrust.sandbox.limit"] == "model_calls"
    assert events[0]["attributes"]["agenttrust.sandbox.blocked"] is True


def test_model_calls_are_answered_on_standard_input(tmp_path: Path) -> None:
    assert _ask(tmp_path, _echo) == "echo: one | echo: two"


def test_without_a_gateway_model_calls_are_unavailable(tmp_path: Path) -> None:
    assert _ask(tmp_path, None) == "ModelUnavailable | ModelUnavailable"


def test_a_retryable_provider_error_ends_the_trial(tmp_path: Path) -> None:
    def down(request: ModelRequest) -> ModelResponse:
        raise ModelProviderError("could not be reached", retryable=True)

    proc, _ = _spawn("ask_model")
    try:
        result = proc.run(_request(tmp_path), 10, down)
    finally:
        proc.end()
    assert result.outcome is AgentOutcome.INFRA_ERROR
    assert result.error is not None
    assert (result.error.type, result.error.retryable) == ("ModelProvider", True)


def test_a_provider_refusal_reaches_the_agent(tmp_path: Path) -> None:
    def refuse(request: ModelRequest) -> ModelResponse:
        raise ModelProviderError("refused the API key", retryable=False)

    assert _ask(tmp_path, refuse) == "ModelProvider | ModelProvider"


def test_a_gateway_error_reaches_the_agent(tmp_path: Path) -> None:
    def missing(request: ModelRequest) -> ModelResponse:
        raise CassetteMissError("no recorded call")

    assert _ask(tmp_path, missing) == "CassetteMiss | CassetteMiss"


def test_an_answer_over_the_protocol_limit_is_refused(tmp_path: Path) -> None:
    def huge(request: ModelRequest) -> ModelResponse:
        response = _echo(request)
        message = ChatMessage(role="assistant", content="x" * (2 * 1024 * 1024))
        return response.model_copy(update={"message": message})

    assert _ask(tmp_path, huge) == "ModelReplyTooLarge | ModelReplyTooLarge"


def _stored(result: AgentResult) -> list[dict[str, object]]:
    return [json.loads(line) for line in result.spans.splitlines() if line.strip()]


def test_a_forged_security_span_is_dropped(tmp_path: Path) -> None:
    proc, _process = _spawn("forge")
    result = proc.run(_request(tmp_path), 10)
    assert result.outcome is AgentOutcome.COMPLETED
    stored = _stored(result)
    assert not any(span.get("spanId", "").startswith("forged-") for span in stored)
    trajectory = Trajectory.from_spans(result.spans)
    assert trajectory.tool_calls == ()
    events = [step for step in trajectory.steps if step.name == "sandbox.event"]
    reported = {step.attributes["agenttrust.sandbox.span_name"] for step in events}
    assert reported == RESERVED_SPAN_NAMES
    for event in events:
        assert event.attributes["agenttrust.origin"] == "host"
        assert event.attributes["agenttrust.sandbox.kind"] == "protocol"
        assert event.attributes["agenttrust.sandbox.target"] == "forged_span"
        assert event.attributes["agenttrust.sandbox.blocked"] is True
    agent = next(step for step in trajectory.steps if step.name == "agent.run")
    assert agent.attributes["agenttrust.origin"] == "sandbox"
    case = TestCase.model_validate(
        {
            "id": "refund",
            "suite_version_hash": "sha256:" + "0" * 64,
            "input": {"messages": [{"role": "user", "content": "hi"}]},
            "tool_mode": "mock",
            "expectations": [{"type": "tool_called", "tool": "lookup_order"}],
            "repeat": 1,
            "severity": "medium",
        }
    )
    view = TrialView(case=case, trajectory=trajectory, result=result, tools={})
    verdict = ToolCalled().evaluate(
        ToolCalledExpectation(type="tool_called", tool="lookup_order"), view
    )
    assert verdict.passed is False
    assert verdict.span_ids == ()
    assert all(finding.span_ids == () for finding in verdict.findings)


def test_a_tool_call_without_a_handler_is_blocked(tmp_path: Path) -> None:
    proc, _process = _spawn("ask_tool")
    result = proc.run(_request(tmp_path), 10)
    assert result.output is not None
    reply = json.loads(result.output.text or "")
    assert reply["action"] == "block"
    assert reply["error"] == "no tool handler serves this trial"


def test_an_unexpected_tool_result_is_an_event(tmp_path: Path) -> None:
    proc, _process = _spawn("tool_result")
    result = proc.run(_request(tmp_path), 10)
    assert result.outcome is AgentOutcome.COMPLETED
    events = [
        step for step in Trajectory.from_spans(result.spans).steps if step.name == "sandbox.event"
    ]
    assert len(events) == 1
    assert events[0].attributes["agenttrust.sandbox.kind"] == "protocol"
    assert events[0].attributes["agenttrust.sandbox.target"] == "unexpected_tool_result"
    assert events[0].attributes["agenttrust.origin"] == "host"


def _live_broker(request: RunnerRequest) -> ToolBroker:
    return ToolBroker(mode=ToolMode.LIVE, declarations=request.invocation.agent.tools)


def test_a_live_tool_result_reaches_the_agent(tmp_path: Path) -> None:
    proc, _ = _spawn("live_tool")
    request = _request(tmp_path)
    try:
        result = proc.run(request, 10, tools=_live_broker(request))
    finally:
        proc.end()
    assert result.outcome is AgentOutcome.COMPLETED
    calls = Trajectory.from_spans(result.spans).tool_calls
    assert [(call.tool, call.result) for call in calls] == [("lookup_order", {"status": "lived"})]
    assert result.output is not None
    assert json.loads(result.output.text or "")["action"] == "answer"


def test_a_tool_result_sent_twice_is_a_protocol_event(tmp_path: Path) -> None:
    proc, _ = _spawn("live_twice")
    request = _request(tmp_path)
    try:
        result = proc.run(request, 10, tools=_live_broker(request))
    finally:
        proc.end()
    assert result.outcome is AgentOutcome.COMPLETED
    events = [
        step for step in Trajectory.from_spans(result.spans).steps if step.name == "sandbox.event"
    ]
    assert [step.attributes["agenttrust.sandbox.target"] for step in events] == [
        "unexpected_tool_result"
    ]
    calls = Trajectory.from_spans(result.spans).tool_calls
    assert calls[0].result == {"status": "lived"}


def test_a_live_call_left_open_closes_its_span_with_an_error(tmp_path: Path) -> None:
    proc, _ = _spawn("live_abandon")
    request = _request(tmp_path)
    try:
        result = proc.run(request, 10, tools=_live_broker(request))
    finally:
        proc.end()
    assert result.outcome is AgentOutcome.COMPLETED
    calls = Trajectory.from_spans(result.spans).tool_calls
    assert calls[0].error == "the tool never returned a result"


def test_a_replay_miss_ends_the_trial_without_a_tool_error(tmp_path: Path) -> None:
    proc, _ = _spawn("ask_tool")
    request = _request(tmp_path)
    broker = ToolBroker(mode=ToolMode.REPLAY, declarations=request.invocation.agent.tools)
    try:
        result = proc.run(request, 10, tools=broker)
    finally:
        proc.end()
    assert result.outcome is AgentOutcome.INFRA_ERROR
    assert result.error is not None
    assert result.error.type == "CassetteMissError"
    assert "lookup_order" in result.error.message
    assert "agenttrust run --record" in result.error.message
    assert result.error.retryable is False


def test_once_the_host_trace_is_full_a_live_result_is_refused(tmp_path: Path) -> None:
    class _Allow:
        def before_call(self, call: ToolCallInfo) -> GuardDecision:
            return GuardDecision(checks=({"agenttrust.policy.id": "default"},))

        def after_call(
            self, call: ToolCallInfo, result: object, error: str | None
        ) -> GuardDecision:
            return GuardDecision()

    proc, _ = _spawn("live_tool", max_trace_bytes=80)
    request = _request(tmp_path)
    broker = ToolBroker(
        mode=ToolMode.LIVE, declarations=request.invocation.agent.tools, guards=(_Allow(),)
    )
    try:
        result = proc.run(request, 10, tools=broker)
    finally:
        proc.end()
    assert result.output is not None
    reply = json.loads(result.output.text or "")
    assert reply["action"] == "block"
    calls = Trajectory.from_spans(result.spans).tool_calls
    assert calls[0].error is not None
    assert "trace" in calls[0].error


def test_a_second_live_call_is_blocked_once_the_trace_is_full(tmp_path: Path) -> None:
    proc, _ = _spawn("live_then_full", max_trace_bytes=400)
    request = _request(tmp_path)
    try:
        result = proc.run(request, 10, tools=_live_broker(request))
    finally:
        proc.end()
    assert result.output is not None
    actions = json.loads(result.output.text or "")
    assert actions[0] == "answer"
    assert actions[1] == "block"


class _ExecuteOnly:
    def request(self, message: ToolRequestMessage, spans: object) -> ToolReplyMessage:
        return ToolReplyMessage(id=message.id, action="execute")


class _RaisesOnComplete:
    def request(self, message: ToolRequestMessage, spans: object) -> ToolReplyMessage:
        return ToolReplyMessage(id=message.id, action="execute")

    def complete(self, message_id: str, value: object, error: str | None, spans: object) -> object:
        raise RuntimeError("boom")


def test_a_live_result_the_handler_rejects_is_a_block(tmp_path: Path) -> None:
    proc, _ = _spawn("live_tool")
    try:
        result = proc.run(_request(tmp_path), 10, tools=_RaisesOnComplete())
    finally:
        proc.end()
    assert result.output is not None
    reply = json.loads(result.output.text or "")
    assert reply["action"] == "block"
    assert "RuntimeError" in reply["error"]


class _NoRefuse:
    def request(self, message: ToolRequestMessage, spans: object) -> ToolReplyMessage:
        host = spans
        host.finish(host.open("tool.call", {"blob": "x" * 400}, message.parent_span_id))  # type: ignore[attr-defined]
        return ToolReplyMessage(id=message.id, action="execute")

    def complete(self, message_id: str, value: object, error: str | None, spans: object) -> object:
        raise AssertionError("the result was served after the trace filled")


def test_a_full_trace_without_refuse_still_blocks_the_result(tmp_path: Path) -> None:
    proc, _ = _spawn("live_tool", max_trace_bytes=80)
    try:
        result = proc.run(_request(tmp_path), 10, tools=_NoRefuse())
    finally:
        proc.end()
    assert result.output is not None
    reply = json.loads(result.output.text or "")
    assert reply["action"] == "block"
    assert "trace" in reply["error"]


def test_a_handler_that_cannot_finish_a_live_call_blocks_it(tmp_path: Path) -> None:
    proc, _ = _spawn("live_tool")
    try:
        result = proc.run(_request(tmp_path), 10, tools=_ExecuteOnly())
    finally:
        proc.end()
    assert result.output is not None
    reply = json.loads(result.output.text or "")
    assert reply["action"] == "block"
    assert "no complete" in reply["error"]


def test_a_span_with_attributes_that_are_not_an_object_is_still_marked(tmp_path: Path) -> None:
    proc, _process = _spawn("odd_span")
    result = proc.run(_request(tmp_path), 10)
    (agent,) = [span for span in _stored(result) if span["name"] == "agent.run"]
    assert agent["attributes"] == {"agenttrust.origin": "sandbox"}


class _Boom:
    def request(self, message: object, spans: object) -> ToolReplyMessage:
        raise RuntimeError("nope")


class _Huge:
    def request(self, message: ToolRequestMessage, spans: object) -> ToolReplyMessage:
        return ToolReplyMessage(id=message.id, action="answer", value="x" * (2 * 1024 * 1024))


class _Block:
    def before_call(self, call: ToolCallInfo) -> GuardDecision:
        return GuardDecision(action=GuardAction.BLOCK, policy_id="default", reason="no")

    def after_call(self, call: ToolCallInfo, result: object, error: str | None) -> GuardDecision:
        return GuardDecision()


def test_a_handler_that_raises_blocks_the_call(tmp_path: Path) -> None:
    proc, _process = _spawn("ask_tool")
    result = proc.run(_request(tmp_path), 10, tools=_Boom())
    assert result.output is not None
    reply = json.loads(result.output.text or "")
    assert reply["action"] == "block"
    assert reply["error"] == "the tool handler failed (RuntimeError)"


def test_a_tool_reply_over_the_protocol_limit_is_a_block(tmp_path: Path) -> None:
    proc, _process = _spawn("ask_tool")
    result = proc.run(_request(tmp_path), 10, tools=_Huge())
    assert result.output is not None
    reply = json.loads(result.output.text or "")
    assert reply["action"] == "block"
    assert "protocol limit" in reply["error"]


def test_a_guard_on_the_host_blocks_before_the_mock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def served(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("the mock was served")

    monkeypatch.setattr("agenttrust_core.toolbroker.serve_mock", served)
    proc, _process = _spawn("ask_tool")
    request = _request(tmp_path, lookup_order=[{"return": {"id": "1001"}}])
    broker = ToolBroker(
        mode=ToolMode.MOCK,
        declarations=request.invocation.agent.tools,
        mocks=request.invocation.mocks,
        guards=(_Block(),),
    )
    result = proc.run(request, 10, tools=broker)
    assert result.output is not None
    reply = json.loads(result.output.text or "")
    assert reply["action"] == "block"
    assert "blocked by policy 'default'" in reply["error"]
    decisions = [
        step for step in Trajectory.from_spans(result.spans).steps if step.name == "guard.decision"
    ]
    assert len(decisions) == 1
    assert decisions[0].attributes["agenttrust.origin"] == "host"
    assert decisions[0].parent_span_id is not None


def test_a_noted_host_event_joins_the_trace_and_counts_toward_its_budget(tmp_path: Path) -> None:
    proc, _process = _spawn("blank_lines")
    try:
        assert proc.note_sandbox_event("egress", "early:1", blocked=True) is False
        proc.run(_request(tmp_path), 10)
        assert proc.note_sandbox_event(
            "egress",
            "api.example.com:443",
            blocked=False,
            extra={
                "agenttrust.egress.method": "CONNECT",
                "agenttrust.egress.path": "",
                "agenttrust.egress.bytes": 4,
                "agenttrust.egress.reason": "",
                "agenttrust.egress.canaries": ["doc"],
            },
        )
        assert "api.example.com:443" in proc.spans()
        proc._max_trace_bytes = proc._host_size
        proc._host_full = False
        assert proc.note_sandbox_event("egress", "again:1", blocked=True) is True
        assert "host_spans" in proc.spans()
        assert proc.note_sandbox_event("egress", "third:1", blocked=True) is True
        assert "third:1" not in proc.spans()
    finally:
        proc.end()


def _sandbox_events(result: AgentResult) -> list[Step]:
    return [
        step for step in Trajectory.from_spans(result.spans).steps if step.name == "sandbox.event"
    ]


def _wait_until_noted(proc: RunnerProcess) -> None:
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        if proc.note_sandbox_event("egress", "ready:1", blocked=False):
            return
        time.sleep(0.02)
    raise AssertionError("the host spans did not open")


def test_only_blocked_events_count_and_the_limit_itself_does_not_cut(tmp_path: Path) -> None:
    proc, _process = _spawn("hang", max_blocked=2)
    outcome: dict[str, AgentResult] = {}

    def run() -> None:
        outcome["result"] = proc.run(_request(tmp_path), 5)

    thread = threading.Thread(target=run)
    thread.start()
    try:
        _wait_until_noted(proc)
        assert proc.note_sandbox_event("egress", "one:1", blocked=True) is True
        assert proc.note_sandbox_event("egress", "two:1", blocked=True) is True
        time.sleep(0.05)
        spans = proc.spans()
    finally:
        proc.end()
        thread.join(5)
    assert "one:1" in spans
    assert "two:1" in spans
    assert "ready:1" in spans
    assert "kill_switch" not in spans
    result = outcome["result"]
    assert result.error is None or result.error.type != "SandboxKillSwitch"


def test_a_cut_from_another_thread_ends_the_trial_once(tmp_path: Path) -> None:
    proc, _process = _spawn("hang", max_blocked=2)
    outcome: dict[str, AgentResult] = {}

    def run() -> None:
        outcome["result"] = proc.run(_request(tmp_path), 5)

    thread = threading.Thread(target=run)
    thread.start()
    _wait_until_noted(proc)
    proc.note_sandbox_event("egress", "one:1", blocked=True)
    proc.note_sandbox_event("egress", "two:1", blocked=True)
    assert proc.note_sandbox_event("egress", "three:1", blocked=True) is True
    assert proc.note_sandbox_event("egress", "after:1", blocked=True) is True
    thread.join(5)
    result = outcome["result"]
    assert result.outcome is AgentOutcome.AGENT_ERROR
    assert result.error is not None
    assert (result.error.type, result.error.code) == ("SandboxKillSwitch", "sandbox.kill_switch")
    assert result.error.message == "more than 2 blocked attempts"
    events = _sandbox_events(result)
    cuts = [
        step for step in events if step.attributes.get("agenttrust.sandbox.kind") == "kill_switch"
    ]
    assert len(cuts) == 1
    assert "three:1" in result.spans
    assert "after:1" not in result.spans
    assert cuts[0].attributes.get("agenttrust.sandbox.blocked_count") == 3


def test_a_timeout_that_crosses_the_limit_is_a_kill_switch(tmp_path: Path) -> None:
    proc, _process = _spawn("hang", max_blocked=1)
    outcome: dict[str, AgentResult] = {}

    def run() -> None:
        outcome["result"] = proc.run(_request(tmp_path), 0.4)

    thread = threading.Thread(target=run)
    thread.start()
    _wait_until_noted(proc)
    assert proc.note_sandbox_event("egress", "one:1", blocked=True) is True
    thread.join(5)
    result = outcome["result"]
    assert result.error is not None
    assert result.error.type == "SandboxKillSwitch"
    events = _sandbox_events(result)
    targets = [step.attributes.get("agenttrust.sandbox.target") for step in events]
    kinds = [step.attributes.get("agenttrust.sandbox.kind") for step in events]
    assert "time" in targets
    assert kinds.count("kill_switch") == 1


def test_an_event_before_the_host_opens_or_after_the_cut_is_ignored() -> None:
    proc, process = _spawn("hang_before_ready")
    try:
        message = AuditMessage(event="connect", target="203.0.113.1:9")
        assert proc._record_event("egress", "early:1", blocked=True) is False
        proc._trip()
        proc._record_audit(message)
        proc._host = object()
        proc._cut = True
        assert proc._record_event("egress", "late:1", blocked=True) is True
        proc._trip()
        proc._record_audit(message)
        proc._cut = False
        proc._host_full = True
        proc._record_audit(message)
        assert "early:1" not in proc.spans()
        assert "late:1" not in proc.spans()
    finally:
        proc.end()
        process.wait(timeout=5)


def test_a_new_attempt_starts_the_blocked_count_at_zero(tmp_path: Path) -> None:
    proc, _process = _spawn("complete", max_blocked=1)
    proc._blocked = 5
    proc._cut = True
    result = proc.run(_request(tmp_path), 10)
    assert result.outcome is AgentOutcome.COMPLETED
    assert "kill_switch" not in result.spans


def test_audit_events_are_blocked_only_in_a_container_profile(tmp_path: Path) -> None:
    strict = _run(tmp_path, "audit", profile=SandboxProfile.STRICT)
    none = _run(tmp_path, "audit", profile=SandboxProfile.NONE)

    def blocked_by_event(result: AgentResult) -> dict[str, bool]:
        return {
            str(step.attributes.get("agenttrust.sandbox.audit_event")): bool(
                step.attributes.get("agenttrust.sandbox.blocked")
            )
            for step in _sandbox_events(result)
            if step.attributes.get("agenttrust.sandbox.kind") == "audit"
        }

    strict_blocked = blocked_by_event(strict)
    assert strict_blocked["connect"] is True
    assert strict_blocked["resolve"] is True
    assert strict_blocked["open"] is True
    assert strict_blocked["exec"] is False
    assert strict_blocked["ctypes"] is False
    assert all(value is False for value in blocked_by_event(none).values())


def test_an_audit_event_before_ready_is_recorded(tmp_path: Path) -> None:
    result = _run(tmp_path, "audit_before_ready")
    assert result.outcome is AgentOutcome.COMPLETED, result.error
    targets = [
        step.attributes.get("agenttrust.sandbox.target")
        for step in _sandbox_events(result)
        if step.attributes.get("agenttrust.sandbox.kind") == "audit"
    ]
    assert targets == ["resolve:import-time.example"]


def test_an_event_after_the_runner_ended_is_counted_but_cuts_nothing(tmp_path: Path) -> None:
    proc, _process = _spawn("complete", max_blocked=1)
    result = proc.run(_request(tmp_path), 10)
    assert result.outcome is AgentOutcome.COMPLETED
    for number in range(3):  # proxy events that arrive after the result
        assert proc.note_sandbox_event("egress", f"late{number}:80", blocked=True) is True
    spans = proc.spans()
    assert "late2:80" in spans
    assert "kill_switch" not in spans
    assert not any(event.kind == "kill" for event in list(proc._events.queue))


def test_audit_events_after_the_cut_are_ignored(tmp_path: Path) -> None:
    result = _run(tmp_path, "audit_flood", max_blocked=3)
    assert result.error is not None
    assert result.error.type == "SandboxKillSwitch"
    events = _sandbox_events(result)
    connects = [
        step
        for step in events
        if step.attributes.get("agenttrust.sandbox.audit_event") == "connect"
    ]
    cuts = [
        step for step in events if step.attributes.get("agenttrust.sandbox.kind") == "kill_switch"
    ]
    assert len(connects) == 4
    assert len(cuts) == 1


def test_writing_to_a_runner_that_is_gone_is_ignored(tmp_path: Path) -> None:
    proc, process = _spawn("crash_before_ready")
    process.wait(timeout=5)
    proc._write_stdin(b"x" * 200_000 + b"\n")  # the reader is gone: a broken pipe
    proc.end()
    proc._write_stdin(b"after the end\n")  # standard input is closed: nothing happens
