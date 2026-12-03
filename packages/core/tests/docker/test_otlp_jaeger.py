"""A quickstart run exported to Jaeger shows every span, including eval.score.

Opt-in (``pytest -m docker``). The image is pinned to the 1.64.0 manifest list.
"""

from __future__ import annotations

import json
import subprocess
import time
import urllib.request
import uuid
from pathlib import Path

import pytest
from cli_runs import copy_quickstart, invoke
from experiment_runs import TrialSpec, make_run, persist

pytestmark = pytest.mark.docker

# jaegertracing/all-in-one:1.64.0
IMAGE = (
    "jaegertracing/all-in-one"
    "@sha256:7e9591218e7ddd51e568ef892e3ea190ae420ecf97c4d718910a3f57e076c216"
)


def _docker(*args: str) -> subprocess.CompletedProcess[str]:
    command = ["docker", *args]
    return subprocess.run(command, capture_output=True, text=True, check=False)


def _port(name: str, container_port: str) -> str:
    listed = _docker("port", name, container_port)
    assert listed.returncode == 0, listed.stderr
    return listed.stdout.strip().rsplit(":", 1)[-1]


def test_a_quickstart_run_shows_up_in_jaeger(tmp_path: Path) -> None:
    name = f"agenttrust-otlp-{uuid.uuid4().hex[:8]}"
    started = _docker(
        "run",
        "--detach",
        "--name",
        name,
        "--publish",
        "127.0.0.1::4318",
        "--publish",
        "127.0.0.1::16686",
        IMAGE,
    )
    if started.returncode != 0:
        pytest.fail(started.stderr)
    try:
        otlp = _port(name, "4318/tcp")
        query = _port(name, "16686/tcp")
        root = copy_quickstart(tmp_path)
        manifest, records = make_run((TrialSpec("refund", suite="functional", steps=1.0),))
        store = persist(root, (manifest, records))
        record = records[0]
        spans = [
            {
                "traceId": "ab" * 16,
                "spanId": "0000000000000001",
                "parentSpanId": "",
                "name": "agent.run",
                "startTimeUnixNano": "1000",
                "endTimeUnixNano": "3000",
            },
            {
                "traceId": "ab" * 16,
                "spanId": "0000000000000002",
                "parentSpanId": "0000000000000001",
                "name": "tool.call",
                "startTimeUnixNano": "1500",
                "endTimeUnixNano": "2500",
                "attributes": {"agenttrust.tool.name": "lookup_order"},
            },
        ]
        now = time.time_ns()
        for index, span in enumerate(spans):
            span["startTimeUnixNano"] = str(now + index)
            span["endTimeUnixNano"] = str(now + index + 1_000_000)
        store.write_trace(
            manifest.run.id,
            record.trial.id,
            [b"\n".join(json.dumps(span).encode() for span in spans) + b"\n"],
        )
        deadline = time.monotonic() + 60
        ready = False
        while time.monotonic() < deadline:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{query}/", timeout=1) as response:
                    ready = response.status == 200
            except OSError:
                ready = False
            if ready:
                break
            time.sleep(0.5)
        assert ready, "Jaeger did not accept queries"
        result = invoke(
            "traces",
            "export",
            manifest.run.id,
            "--project",
            str(root),
            "--endpoint",
            f"http://127.0.0.1:{otlp}/v1/traces",
            "--no-color",
            "--lenient-env",
        )
        assert result.exit_code == 0, (result.output, result.stderr)
        service = manifest.agent_version.agent_id
        found: set[str] = set()
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            url = f"http://127.0.0.1:{query}/api/traces?service={service}&lookback=1h"
            try:
                with urllib.request.urlopen(url, timeout=2) as response:
                    payload = json.loads(response.read())
            except OSError:
                payload = {"data": []}
            for trace in payload.get("data", []):
                found.update(span.get("operationName", "") for span in trace.get("spans", []))
            if {"agent.run", "tool.call", "eval.score"} <= found:
                break
            time.sleep(0.5)
        services = b""
        try:
            services_url = f"http://127.0.0.1:{query}/api/services"
            with urllib.request.urlopen(services_url, timeout=2) as response:
                services = response.read()
        except OSError as error:
            services = str(error).encode()
        assert {"agent.run", "tool.call", "eval.score"} <= found, services
    finally:
        _docker("rm", "--force", name)
