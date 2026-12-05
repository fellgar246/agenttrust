"""``python -m agenttrust.runner`` as a real process: descriptors, exit codes, timing."""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from sdk_helpers import tool_request, write_agent

from agenttrust.runner import EXIT_BAD_REQUEST
from agenttrust_core.models.execution import (
    AgentOutcome,
    ReadyMessage,
    ResultMessage,
    SpanMessage,
    ToolReplyMessage,
    ToolRequestMessage,
    parse_runner_message,
)

MOCKS: dict[str, list[dict[str, Any]]] = {
    "lookup_order": [{"return": {"id": "1002", "status": "shipped"}}]
}


def _start(project: Path, workdir: Path, data: bytes) -> subprocess.CompletedProcess[bytes]:
    environment = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(workdir),
        "PYTHONPATH": str(project),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    return subprocess.run(
        [sys.executable, "-m", "agenttrust.runner"],
        input=data,
        cwd=workdir,
        env=environment,
        capture_output=True,
        timeout=30,
        check=False,
    )


def test_the_agent_output_goes_to_the_log(tmp_path: Path) -> None:
    project, workdir = tmp_path / "project", tmp_path / "work"
    workdir.mkdir()
    entrypoint = write_agent(
        project,
        """
        import subprocess
        import sys
        import threading
        import time

        from agenttrust import tool

        @tool
        def lookup_order(order_id: str) -> dict: ...

        def run(inp, ctx):
            print("agent says hello")
            subprocess.run([sys.executable, "-c", "print('child says hello')"], check=True)
            threading.Thread(target=time.sleep, args=(60,)).start()  # never joined
            order = lookup_order(order_id="1002")
            return f"Order {order['id']} is {order['status']}."
        """,
        package="process_agent",
    )
    request = tool_request(mocks=MOCKS, agent={"entrypoint": entrypoint})
    started = time.monotonic()
    process = subprocess.Popen(
        [sys.executable, "-m", "agenttrust.runner"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=workdir,
        env={
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(workdir),
            "PYTHONPATH": str(project),
            "PYTHONDONTWRITEBYTECODE": "1",
        },
    )
    assert process.stdin is not None
    assert process.stdout is not None
    process.stdin.write(request.model_dump_json().encode() + b"\n")
    process.stdin.flush()
    messages = []
    while True:
        line = process.stdout.readline()
        assert line, process.stderr.read() if process.stderr else b""
        message = parse_runner_message(line)
        messages.append(message)
        if isinstance(message, ToolRequestMessage):
            reply = ToolReplyMessage(
                id=message.id,
                action="answer",
                value={"id": "1002", "status": "shipped"},
            )
            process.stdin.write(reply.model_dump_json().encode() + b"\n")
            process.stdin.flush()
        if isinstance(message, ResultMessage):
            break
    process.stdin.close()
    stderr = process.stderr.read() if process.stderr is not None else b""
    assert process.wait(timeout=20) == 0
    assert time.monotonic() - started < 20  # the sleeping thread did not keep it alive
    assert isinstance(messages[0], ReadyMessage)
    assert [message.span["name"] for message in messages if isinstance(message, SpanMessage)] == [
        "agent.run"
    ]
    result = messages[-1]
    assert isinstance(result, ResultMessage)
    assert result.outcome is AgentOutcome.COMPLETED
    assert result.output is not None
    assert result.output.text == "Order 1002 is shipped."
    log = stderr.decode()
    assert "agent says hello" in log
    assert "child says hello" in log


def test_an_invalid_request_exits_before_ready(tmp_path: Path) -> None:
    finished = _start(tmp_path, tmp_path, b'{"protocol": 2}\n')
    assert finished.returncode == EXIT_BAD_REQUEST
    assert finished.stdout == b""
    assert b"invalid request: protocol: Input should be 3" in finished.stderr
