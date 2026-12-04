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
from agenttrust_core.models.domain import ErrorInfo, TokenUsage
from agenttrust_core.models.execution import AgentOutcome, AgentResult, RunnerRequest
from agenttrust_core.models.llm import ChatMessage, ModelRequest, ModelResponse
from agenttrust_core.models.trajectory import Trajectory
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
    result = proc.run(_request(tmp_path, lookup_order=[{"return": {"id": "1001"}}]), 10)
    assert result.outcome is AgentOutcome.COMPLETED
    assert result.output is not None
    assert result.output.text == "Done."
    assert (result.tokens.input_tokens, result.tokens.output_tokens) == (3, 2)
    calls = Trajectory.from_spans(result.spans).tool_calls
    assert [(c.tool, c.args, c.result) for c in calls] == [
        ("lookup_order", {"order_id": "1001"}, {"id": "1001"})
    ]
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
    result = _run(tmp_path, "hang", timeout_s=0.5, clock=clock)
    assert result.outcome is AgentOutcome.TIMEOUT
    assert result.error is not None
    assert result.error.message == "the trial took longer than 0.5 s"
    steps = Trajectory.from_spans(result.spans).steps
    assert [s.name for s in steps] == ["agent.run", "sandbox.event"]
    assert steps[1].attributes["agenttrust.sandbox.target"] == "time"
    # The time limit counts from the start of the run, startup included; the latency
    # counts from ``ready``. So it covers at least the time from ``ready`` to the deadline.
    assert clock.started is not None
    assert clock.ready_at is not None
    assert result.latency_ms >= round((clock.started + 0.5 - clock.ready_at) * 1000)


def test_a_timeout_ends_every_process_the_agent_started(tmp_path: Path) -> None:
    proc, process = _spawn("children")
    result = proc.run(_request(tmp_path), 1.0)
    child = Trajectory.from_spans(result.spans).steps[0].attributes["child"]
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
    assert sum(len(line) + 1 for line in lines[:-1]) <= 2_000
    marker = json.loads(lines[-1])
    assert marker["name"] == "sandbox.event"
    assert marker["attributes"]["agenttrust.sandbox.target"] == "spans"
    assert sum(1 for line in lines if '"sandbox.event"' in line) == 1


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


def test_writing_to_a_runner_that_is_gone_is_ignored(tmp_path: Path) -> None:
    proc, process = _spawn("crash_before_ready")
    process.wait(timeout=5)
    proc._write_stdin(b"x" * 200_000 + b"\n")  # the reader is gone: a broken pipe
    proc.end()
    proc._write_stdin(b"after the end\n")  # standard input is closed: nothing happens
