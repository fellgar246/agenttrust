"""The agent runner, in process: requests, preparation, outcomes and the protocol writer."""

from __future__ import annotations

import importlib
import io
import json
import runpy
import sys
import threading
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from sdk_helpers import tool_request, write_agent

from agenttrust import runner
from agenttrust._conversions import trial_run
from agenttrust.context import in_runner_process
from agenttrust.runner import (
    EXIT_BAD_REQUEST,
    MAX_RESULT_BYTES,
    EntrypointError,
    ProtocolWriter,
    RequestError,
    load_entrypoint,
    prepare_trial,
    project_root,
    read_request,
    run_trial,
)
from agenttrust_core.models.execution import (
    MAX_MESSAGE_BYTES,
    AgentOutcome,
    ReadyMessage,
    ResultMessage,
    RunnerRequest,
    SpanMessage,
    parse_runner_message,
)
from agenttrust_core.models.trajectory import Trajectory

MOCKS: dict[str, list[dict[str, Any]]] = {
    "lookup_order": [{"return": {"id": "1002", "status": "shipped"}}],
    "verify_identity": [{"return": {"verified": True}}],
    "issue_refund": [{"return": {"ok": True}}],
}
POLICY = {"name": "default", "config_hash": "sha256:" + "a" * 64}


@pytest.fixture
def agent_code(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[[str], str]]:
    """Writes an agent module under a fresh package name; returns its entrypoint."""
    monkeypatch.syspath_prepend(str(tmp_path))
    package = f"agent_{uuid.uuid4().hex[:12]}"

    def write(code: str) -> str:
        entrypoint = write_agent(tmp_path, code, package=package)
        importlib.invalidate_caches()
        return entrypoint

    yield write
    for name in [name for name in sys.modules if name.split(".")[0] == package]:
        del sys.modules[name]


def _run(request: RunnerRequest) -> tuple[ResultMessage, list[dict[str, Any]]]:
    stream = io.BytesIO()
    writer = ProtocolWriter(stream)
    result = run_trial(request, prepare_trial(request, writer))
    messages = [parse_runner_message(line) for line in stream.getvalue().splitlines()]
    spans = [message.span for message in messages if isinstance(message, SpanMessage)]
    return result, spans


def _request(entrypoint: str, **changes: Any) -> RunnerRequest:
    return tool_request(mocks=MOCKS, agent={"entrypoint": entrypoint}, **changes)


# --------------------------------------------------------------------------- outcomes


def test_trace_of_three_tool_calls(agent_code: Callable[[str], str]) -> None:
    entrypoint = agent_code(
        """
        from agenttrust import AgentOutput, tool

        @tool
        def lookup_order(order_id: str) -> dict:
            raise AssertionError("the real tool ran")

        @tool
        def verify_identity(order_id: str) -> dict:
            raise AssertionError("the real tool ran")

        def run(inp, ctx):
            order = lookup_order(order_id="1002")
            verify_identity(order_id=order["id"])
            ctx.tools.call("issue_refund", {"order_id": order["id"]})
            print("refunded", order["id"])
            return AgentOutput(final_answer="Refunded.", data={"order": order})
        """
    )
    result, spans = _run(_request(entrypoint))
    assert result.outcome is AgentOutcome.COMPLETED
    assert result.output is not None
    assert (result.output.text, result.output.data) == (
        "Refunded.",
        {"order": {"id": "1002", "status": "shipped"}},
    )
    trajectory = Trajectory.from_spans("".join(json.dumps(span) + "\n" for span in spans))
    (root,) = [step for step in trajectory.steps if step.name == "agent.run"]
    calls = trajectory.tool_calls
    assert [(call.tool, call.args) for call in calls] == [
        ("lookup_order", {"order_id": "1002"}),
        ("verify_identity", {"order_id": "1002"}),
        ("issue_refund", {"order_id": "1002"}),
    ]
    assert [call.result for call in calls] == [
        {"id": "1002", "status": "shipped"},
        {"verified": True},
        {"ok": True},
    ]
    assert {call.parent_span_id for call in calls} == {root.span_id}
    request = _request(entrypoint)
    assert root.attributes["agenttrust.agent.name"] == "support"
    assert root.attributes["agenttrust.seed"] == request.invocation.seed


@pytest.mark.parametrize(
    ("code", "text"),
    [
        ("def run(inp, ctx):\n    return 'Order 1002 is shipped.'", "Order 1002 is shipped."),
        ("def run(inp, ctx):\n    return None", None),
        (
            "import asyncio\nasync def run(inp, ctx):\n    await asyncio.sleep(0)\n"
            "    return inp.last_user_message",
            "Where is order 1002?",
        ),
        (
            "from agenttrust import agent\n@agent(name='support')\nasync def run(inp, ctx):\n"
            "    return str(ctx.seed)",
            "7",
        ),
        (
            "class Agent:\n    async def __call__(self, inp, ctx):\n        return 'called'\n"
            "run = Agent()",
            "called",
        ),
    ],
)
def test_completed_agents(agent_code: Callable[[str], str], code: str, text: str | None) -> None:
    result, _ = _run(_request(agent_code(code)))
    assert result.outcome is AgentOutcome.COMPLETED
    assert (result.output.text if result.output else None) == text


@pytest.mark.parametrize(
    ("code", "kind", "message", "error_code"),
    [
        (
            "def run(inp, ctx):\n    raise ValueError('bad input')",
            "ValueError",
            "bad input",
            "agent.exception",
        ),
        (
            "def run(inp, ctx):\n    ctx.tools.call('delete_account')",
            "ToolError",
            "tool 'delete_account' is not declared in agenttrust.yaml",
            "agent.exception",
        ),
        (
            "def run(inp, ctx):\n    return 42",
            "InvalidAgentOutput",
            "the agent returned a int",
            "agent.output",
        ),
        (
            "from agenttrust import AgentOutput\ndef run(inp, ctx):\n"
            "    return AgentOutput(data={'when': {1, 2}})",
            "InvalidAgentOutput",
            "data['when'] is of type set",
            "agent.output",
        ),
        (
            "import sys\ndef run(inp, ctx):\n    sys.exit(3)",
            "AgentExited",
            "the agent called sys.exit(3)",
            "agent.exited",
        ),
        (
            "def run(inp, ctx):\n    raise KeyboardInterrupt",
            "KeyboardInterrupt",
            "",
            "agent.exception",
        ),
        (
            "1 / 0\ndef run(inp, ctx):\n    return 'never'",
            "EntrypointError",
            "failed: ZeroDivisionError: division by zero",
            "agent.entrypoint",
        ),
        (
            "def main(inp, ctx):\n    return 'misnamed'",
            "EntrypointError",
            "does not exist: no attribute 'run'",
            "agent.entrypoint",
        ),
        ("run = 3", "EntrypointError", "is a int, not a callable", "agent.entrypoint"),
    ],
)
def test_agent_errors(
    agent_code: Callable[[str], str], code: str, kind: str, message: str, error_code: str
) -> None:
    result, spans = _run(_request(agent_code(code)))
    assert result.outcome is AgentOutcome.AGENT_ERROR
    assert result.error is not None
    assert (result.error.type, result.error.code) == (kind, error_code)
    assert message in result.error.message
    (run_span,) = [span for span in spans if span["name"] == "agent.run"]
    assert run_span["status"]["code"] == 2
    assert run_span["status"]["message"].startswith(kind)


def test_a_huge_output_is_an_agent_error(agent_code: Callable[[str], str]) -> None:
    entrypoint = agent_code(f"def run(inp, ctx):\n    return 'x' * {MAX_MESSAGE_BYTES}")
    result, _ = _run(_request(entrypoint))
    assert result.outcome is AgentOutcome.AGENT_ERROR
    assert result.error is not None
    assert result.error.type == "OutputTooLarge"
    assert f"the limit is {MAX_RESULT_BYTES}" in result.error.message


def test_a_failure_of_the_runner_is_a_platform_error(
    agent_code: Callable[[str], str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(case: object) -> object:
        raise RuntimeError("cannot convert")

    monkeypatch.setattr(runner, "agent_input", broken)
    result, spans = _run(_request(agent_code("def run(inp, ctx):\n    return 'ok'")))
    assert result.outcome is AgentOutcome.INFRA_ERROR
    assert result.error is not None
    assert (result.error.type, result.error.code) == ("RunnerError", "runner.error")
    assert "RuntimeError: cannot convert" in result.error.message
    assert spans == []


def test_a_trial_without_a_tracer_still_runs(agent_code: Callable[[str], str]) -> None:
    entrypoint = agent_code(
        "def run(inp, ctx):\n    if ctx.seed == 0:\n        raise ValueError('seed 0')\n"
        "    return 'ok'"
    )
    request = _request(entrypoint)
    assert run_trial(request, trial_run(request)).outcome is AgentOutcome.COMPLETED
    seeded = request.model_copy(
        update={"invocation": request.invocation.model_copy(update={"seed": 0})}
    )
    assert run_trial(seeded, trial_run(seeded)).outcome is AgentOutcome.AGENT_ERROR


# --------------------------------------------------------------------------- entrypoints


def test_entrypoints_can_name_nested_attributes(agent_code: Callable[[str], str]) -> None:
    entrypoint = agent_code("class Agents:\n    @staticmethod\n    def run(inp, ctx): ...")
    function = load_entrypoint(entrypoint.replace(":run", ":Agents.run"))
    assert function.__qualname__ == "Agents.run"


@pytest.mark.parametrize("spec", ["nowhere_to_be_found.main:run", "agenttrust.missing_module:run"])
def test_missing_modules_are_named(spec: str) -> None:
    module = spec.split(":")[0]
    with pytest.raises(EntrypointError, match=f"module '{module}' of entrypoint .* not in the"):
        load_entrypoint(spec)


def test_missing_dependencies_of_the_agent_are_import_errors(
    agent_code: Callable[[str], str],
) -> None:
    entrypoint = agent_code("import a_dependency_nobody_installed\ndef run(inp, ctx): ...")
    with pytest.raises(EntrypointError, match="ModuleNotFoundError: No module named"):
        load_entrypoint(entrypoint)


# --------------------------------------------------------------------------- requests


def test_read_request() -> None:
    request = tool_request()
    line = request.model_dump_json().encode() + b"\n"
    assert read_request(io.BytesIO(line + b"ignored")) == request


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"", "no request on standard input"),
        (b"\n", "no request on standard input"),
        (b"x" * (MAX_MESSAGE_BYTES + 5) + b"\n", "longer than"),
        (b"not json\n", "invalid request: request: Invalid JSON"),
        (b'{"protocol": 1}\n', "invalid request: protocol: Input should be 3"),
        (b'{"protocol": 2}\n', "invalid request: protocol: Input should be 3"),
    ],
)
def test_bad_requests(data: bytes, message: str) -> None:
    with pytest.raises(RequestError, match=message):
        read_request(io.BytesIO(data))


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"agent": {"adapter": "crewai"}}, "agent adapter 'crewai' is not installed"),
    ],
)
def test_requests_the_runner_cannot_serve(changes: dict[str, Any], message: str) -> None:
    with pytest.raises(RequestError, match=message):
        prepare_trial(tool_request(**changes), ProtocolWriter(io.BytesIO()))


def test_a_hosted_trial_accepts_replay_and_live() -> None:
    for mode in ("replay", "live"):
        prepare_trial(tool_request(tool_mode=mode), ProtocolWriter(io.BytesIO()), io.BytesIO())


def test_a_protocol_violation_without_a_tracer_is_an_agent_error(
    agent_code: Callable[[str], str],
) -> None:
    entrypoint = agent_code(
        """
        from agenttrust.errors import ProtocolViolation

        def run(inp, ctx):
            raise ProtocolViolation("the host asked the runner to execute tool 'lookup_order'")
        """
    )
    request = _request(entrypoint)
    result = run_trial(request, trial_run(request))
    assert result.outcome is AgentOutcome.AGENT_ERROR
    assert result.error is not None
    assert result.error.type == "ProtocolError"
    assert result.error.code == "runner.protocol"


def test_the_runner_does_not_apply_guards(agent_code: Callable[[str], str]) -> None:
    """Guards run on the host. Without a host the in-process broker has none."""
    entrypoint = agent_code(
        """
        def run(inp, ctx):
            return str(ctx.tools.call("lookup_order", {"order_id": "1001"}))
        """
    )
    request = tool_request(
        mocks={"lookup_order": [{"return": {"id": "1001"}}]},
        agent={"entrypoint": entrypoint},
        policies=[POLICY],
    )
    result, spans = _run(request)
    assert result.outcome is AgentOutcome.COMPLETED
    assert result.output is not None
    assert "1001" in (result.output.text or "")
    security = [
        span["name"] for span in spans if span["name"] in {"policy.check", "guard.decision"}
    ]
    assert security == []


def test_project_root(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("PYTHONPATH", f"{tmp_path}:/elsewhere")
    assert project_root() == tmp_path
    monkeypatch.delenv("PYTHONPATH")
    monkeypatch.chdir(tmp_path)
    assert project_root() == tmp_path


# --------------------------------------------------------------------------- protocol


def test_writer_sends_one_line_per_message_from_many_threads() -> None:
    stream = io.BytesIO()
    writer = ProtocolWriter(stream)

    def send() -> None:
        for number in range(50):
            writer.span({"name": "tool.call", "spanId": f"{number:016x}", "attributes": {}})

    threads = [threading.Thread(target=send) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    lines = stream.getvalue().splitlines()
    assert len(lines) == 200
    assert all(isinstance(parse_runner_message(line), SpanMessage) for line in lines)


def test_writer_drops_messages_once_the_sandbox_stops_reading() -> None:
    class Closed(io.BytesIO):
        def write(self, data: Any) -> int:
            raise BrokenPipeError

    writer = ProtocolWriter(Closed())
    writer.send(ReadyMessage())
    assert writer.broken
    writer.send(ReadyMessage())
    writer.close()
    writer.close()


# --------------------------------------------------------------------------- main


class _ExitCalledError(Exception):
    def __init__(self, code: int) -> None:
        super().__init__(code)
        self.code = code


@pytest.fixture
def process(monkeypatch: pytest.MonkeyPatch) -> io.BytesIO:
    """``main`` without touching this process's descriptors or exiting it."""
    stream = io.BytesIO()
    stream.close = lambda: None  # type: ignore[method-assign]  # keep it readable
    monkeypatch.setattr(runner, "open_protocol", lambda: stream)

    def exit_process(code: int) -> None:
        raise _ExitCalledError(code)

    monkeypatch.setattr(runner.os, "_exit", exit_process)
    return stream


def test_main_serves_one_trial(agent_code: Callable[[str], str], process: io.BytesIO) -> None:
    request = _request(agent_code("def run(inp, ctx):\n    return 'served'"))
    with pytest.raises(_ExitCalledError) as exited:
        runner.main(io.BytesIO(request.model_dump_json().encode() + b"\n"))
    assert exited.value.code == 0
    messages = [parse_runner_message(line) for line in process.getvalue().splitlines()]
    assert isinstance(messages[0], ReadyMessage)
    assert isinstance(messages[-1], ResultMessage)
    assert messages[-1].output is not None
    assert messages[-1].output.text == "served"
    assert in_runner_process()


def test_main_does_not_load_policies_before_ready(process: io.BytesIO) -> None:
    """A policy reference is the host's to load. The runner still starts."""
    request = tool_request(policies=[POLICY])
    with pytest.raises(_ExitCalledError) as exited:
        runner.main(io.BytesIO(request.model_dump_json().encode() + b"\n"))
    assert exited.value.code == 0
    messages = [parse_runner_message(line) for line in process.getvalue().splitlines()]
    assert isinstance(messages[0], ReadyMessage)
    assert isinstance(messages[-1], ResultMessage)
    assert messages[-1].outcome is AgentOutcome.AGENT_ERROR


def test_main_exits_before_ready_on_a_bad_request(
    process: io.BytesIO, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(_ExitCalledError) as exited:
        runner.main(io.BytesIO(b"not json\n"))
    assert exited.value.code == EXIT_BAD_REQUEST
    assert process.getvalue() == b""
    assert "agenttrust runner: invalid request" in capsys.readouterr().err


def test_open_protocol_moves_the_agent_output_to_standard_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, tuple[Any, ...]]] = []
    monkeypatch.setattr(runner.os, "dup", lambda fd: calls.append(("dup", (fd,))) or 9)
    monkeypatch.setattr(runner.os, "dup2", lambda fd, to: calls.append(("dup2", (fd, to))))
    monkeypatch.setattr(runner.os, "fdopen", lambda fd, mode: calls.append(("fdopen", (fd, mode))))
    runner.open_protocol()
    assert calls == [("dup", (1,)), ("dup2", (2, 1)), ("fdopen", (9, "wb"))]


def test_an_unsupported_tool_mode_is_a_request_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("agenttrust.tools.SUPPORTED_MODES", frozenset())
    request = tool_request()
    with pytest.raises(RequestError, match="is not supported"):
        prepare_trial(request, ProtocolWriter(io.BytesIO()))
    with pytest.raises(RequestError, match="is not supported"):
        prepare_trial(request, ProtocolWriter(io.BytesIO()), io.BytesIO())


def _adapters(monkeypatch: pytest.MonkeyPatch, *loaded: object) -> None:
    class _Entry:
        name = "custom"
        value = "tests:adapt"

        def __init__(self, obj: object) -> None:
            self._obj = obj
            self.dist = type("Dist", (), {"name": "adapter-plugin", "version": "0.2.0"})()

        def load(self) -> object:
            if isinstance(self._obj, BaseException):
                raise self._obj
            return self._obj

    entries = [_Entry(obj) for obj in loaded]

    def entry_points(*, group: str, name: str | None = None) -> list[_Entry]:
        if group != "agenttrust.adapters":
            return []
        if name not in (None, "custom"):
            return []
        return entries

    monkeypatch.setattr("agenttrust_core.plugins.entry_points", entry_points)


def test_http_is_not_served(agent_code: Callable[[str], str]) -> None:
    agent_code("def run(inp, ctx):\n    return 'ok'\n")
    request = tool_request(
        agent={"adapter": "http", "endpoint": "http://127.0.0.1:9", "entrypoint": None}
    )
    with pytest.raises(RequestError, match="not available in this runner"):
        prepare_trial(request, ProtocolWriter(io.BytesIO()))
    with pytest.raises(EntrypointError, match="not available in this runner"):
        load_entrypoint("unused:run", "http")


def test_a_plugin_adapter_runs_when_it_is_installed(
    agent_code: Callable[[str], str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def adapt(target: Callable[..., Any]) -> Callable[..., Any]:
        return target

    adapt.AGENTTRUST_PLUGIN_API = 1  # type: ignore[attr-defined]
    _adapters(monkeypatch, adapt)
    entry = agent_code("def run(inp, ctx):\n    return 'ok'\n")
    request = tool_request(mocks=MOCKS, agent={"adapter": "custom", "entrypoint": entry})
    result, _spans = _run(request)
    assert result.outcome is AgentOutcome.COMPLETED


def test_a_plugin_adapter_class_adapts_the_entrypoint(
    agent_code: Callable[[str], str], monkeypatch: pytest.MonkeyPatch
) -> None:
    class _Adapter:
        AGENTTRUST_PLUGIN_API = 1

        def adapt(self, target: Callable[..., Any]) -> Callable[..., Any]:
            return target

    _adapters(monkeypatch, _Adapter)
    entry = agent_code("def run(inp, ctx):\n    return 'ok'\n")
    request = tool_request(mocks=MOCKS, agent={"adapter": "custom", "entrypoint": entry})
    result, _spans = _run(request)
    assert result.outcome is AgentOutcome.COMPLETED


def test_a_missing_plugin_adapter_names_the_image(
    agent_code: Callable[[str], str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _adapters(monkeypatch)
    entry = agent_code("def run(inp, ctx):\n    return 'ok'\n")
    request = tool_request(mocks=MOCKS, agent={"adapter": "custom", "entrypoint": entry})
    with pytest.raises(RequestError, match="none profile"):
        prepare_trial(request, ProtocolWriter(io.BytesIO()))


def test_a_plugin_adapter_that_fails_to_load_is_a_request_error(
    agent_code: Callable[[str], str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _adapters(monkeypatch, ImportError("no adapter"))
    entry = agent_code("def run(inp, ctx):\n    return 'ok'\n")
    request = tool_request(mocks=MOCKS, agent={"adapter": "custom", "entrypoint": entry})
    with pytest.raises(RequestError, match="ImportError: no adapter"):
        prepare_trial(request, ProtocolWriter(io.BytesIO()))


def test_two_plugin_adapters_and_a_broken_one_are_refused(
    agent_code: Callable[[str], str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def adapt(target: Callable[..., Any]) -> Callable[..., Any]:
        return target

    adapt.AGENTTRUST_PLUGIN_API = 1  # type: ignore[attr-defined]
    _adapters(monkeypatch, adapt, adapt)
    entry = agent_code("def run(inp, ctx):\n    return 'ok'\n")
    request = tool_request(mocks=MOCKS, agent={"adapter": "custom", "entrypoint": entry})
    with pytest.raises(RequestError, match="both adapter-plugin and adapter-plugin"):
        prepare_trial(request, ProtocolWriter(io.BytesIO()))

    class _Boom:
        AGENTTRUST_PLUGIN_API = 1

        def __init__(self) -> None:
            raise RuntimeError("init failed")

    _adapters(monkeypatch, _Boom)
    with pytest.raises(EntrypointError, match="could not be constructed"):
        load_entrypoint(entry, "custom")

    _adapters(monkeypatch, ImportError("no adapter"))
    with pytest.raises(EntrypointError, match="ImportError: no adapter"):
        load_entrypoint(entry, "custom")

    class _Raises:
        AGENTTRUST_PLUGIN_API = 1

        def adapt(self, target: object) -> object:
            raise RuntimeError("adapt failed")

    _adapters(monkeypatch, _Raises)
    with pytest.raises(EntrypointError, match="failed on"):
        load_entrypoint(entry, "custom")

    inert = type("Inert", (), {"AGENTTRUST_PLUGIN_API": 1})()
    _adapters(monkeypatch, inert)
    with pytest.raises(EntrypointError, match="is not callable"):
        load_entrypoint(entry, "custom")


def test_a_plugin_adapter_must_return_a_callable(
    agent_code: Callable[[str], str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def adapt(_target: object) -> int:
        return 1

    adapt.AGENTTRUST_PLUGIN_API = 1  # type: ignore[attr-defined]
    _adapters(monkeypatch, adapt)
    entry = agent_code("def run(inp, ctx):\n    return 'ok'\n")
    with pytest.raises(EntrypointError, match="not a callable"):
        load_entrypoint(entry, "custom")


def test_module_entry_point(monkeypatch: pytest.MonkeyPatch) -> None:
    called: list[bool] = []
    monkeypatch.setattr(runner, "main", lambda: called.append(True))
    runpy.run_module("agenttrust.runner", run_name="__main__")
    assert called == [True]
