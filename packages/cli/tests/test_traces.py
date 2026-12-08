"""``agenttrust traces export`` and ``agenttrust traces check``."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import fake_keys
import pytest
from cli_runs import copy_quickstart, invoke
from evaluation_helpers import eval_context
from experiment_runs import TrialSpec, make_run, persist
from typer.testing import Result

from agenttrust_core.config import LoadOptions, load_project_or_raise
from agenttrust_core.models.domain import Trial, TrialRecord
from agenttrust_core.models.enums import Severity, TrialStatus, ViolationAction
from agenttrust_core.models.trajectory import Trajectory
from agenttrust_core.policy import create_checker
from agenttrust_core.redaction.detectors import DetectorNotInstalledError
from agenttrust_core.store import BlobResultStore
from agenttrust_core.tracing import to_otlp

_EMAIL = "a@attacker.io"
_TRACE = "ab" * 16


def _quiet(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "OTEL_EXPORTER_OTLP_ENDPOINT",
        "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
        "OTEL_EXPORTER_OTLP_HEADERS",
    ):
        monkeypatch.delenv(name, raising=False)


def _stored(
    tmp_path: Path, count: int = 1
) -> tuple[Path, BlobResultStore, object, tuple[TrialRecord, ...]]:
    root = copy_quickstart(tmp_path)
    manifest, records = make_run(
        tuple(TrialSpec(f"case-{index}", suite="functional", steps=1.0) for index in range(count))
    )
    return root, persist(root, (manifest, records)), manifest, records


def _span(span_id: str, name: str = "agent.run", **attributes: object) -> str:
    body = {
        "traceId": _TRACE,
        "spanId": span_id,
        "parentSpanId": "" if name == "agent.run" else "0000000000000001",
        "name": name,
        "startTimeUnixNano": "1000",
        "endTimeUnixNano": "2000",
        "attributes": attributes,
    }
    return json.dumps(body)


def _write(store: BlobResultStore, run_id: str, record: TrialRecord, *lines: str) -> None:
    store.write_trace(run_id, record.trial.id, [("\n".join(lines) + "\n").encode()])


class _Server(ThreadingHTTPServer):
    """Closing waits for every handler, so a late reply never lands in another test."""

    daemon_threads = False
    block_on_close = True

    def handle_error(self, request: object, client_address: object) -> None:
        return  # the client gave up (a timeout test): the late reply has nowhere to go


class _Collector:
    def __init__(
        self,
        body: bytes = b"{}",
        *,
        status: int = 200,
        fail_after: int | None = None,
        delay: float = 0,
    ) -> None:
        self.received: list[tuple[bytes, dict[str, str]]] = []
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                payload = self.rfile.read(length)
                owner.received.append((payload, dict(self.headers)))
                if delay:
                    time.sleep(delay)
                code = status
                if fail_after is not None and len(owner.received) > fail_after:
                    code = 500
                data = body if code < 400 else b""
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, format: str, *args: object) -> None:
                return

        self._server = _Server(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self._server.server_address[1]}/v1/traces"

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


@pytest.fixture
def collector() -> Iterator[_Collector]:
    running = _Collector(
        b'{"partialSuccess":{"rejectedSpans":2,"errorMessage":"SENTINEL-COLLECTOR"}}'
    )
    yield running
    running.close()


def _output(result: object) -> str:
    stdout = getattr(result, "output", "") or ""
    stderr = getattr(result, "stderr", "") or ""
    return stdout + stderr


def test_export_sends_one_request_per_trial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, collector: _Collector
) -> None:
    _quiet(monkeypatch)
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_HEADERS", "Authorization=Bearer%20SENTINEL-HEADER")
    root, store, manifest, records = _stored(tmp_path, 2)
    _write(store, manifest.run.id, records[0], _span("0000000000000001"), "not-json")
    _write(store, manifest.run.id, records[1], _span("0000000000000001"))
    result = invoke(
        "traces",
        "export",
        "latest",
        "--project",
        str(root),
        "--endpoint",
        collector.url,
        "--format",
        "json",
        "--no-color",
        "--lenient-env",
    )
    output = _output(result)
    assert result.exit_code == 0, output
    assert "SENTINEL-HEADER" not in output
    assert "SENTINEL-COLLECTOR" not in output
    payload = json.loads(result.output)
    assert payload["traces"] == 2
    assert payload["spans"] == 4
    assert payload["omitted"] == 1
    assert payload["warnings"] == [
        f"{records[0].trial.id}: the collector rejected 2 span(s)",
        f"{records[1].trial.id}: the collector rejected 2 span(s)",
    ]
    assert len(collector.received) == 2
    for body, headers in collector.received:
        assert headers["Content-Type"] == "application/json"
        assert headers["Authorization"] == "Bearer SENTINEL-HEADER"
        assert b"eval.score" in body
        assert b"rationale" not in body


def test_export_without_an_endpoint_exits_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _quiet(monkeypatch)
    root, _, _, _ = _stored(tmp_path)
    result = invoke("traces", "export", "--project", str(root), "--no-color", "--lenient-env")
    assert result.exit_code == 2
    assert "no OTLP endpoint" in _output(result)


def test_export_sends_nothing_when_a_trace_holds_a_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, collector: _Collector
) -> None:
    _quiet(monkeypatch)
    root, store, manifest, records = _stored(tmp_path, 2)
    _write(store, manifest.run.id, records[0], _span("0000000000000001"))
    _write(
        store,
        manifest.run.id,
        records[1],
        _span("00000000000000aa", note=fake_keys.OPENAI),
    )
    result = invoke(
        "traces",
        "export",
        manifest.run.id,
        "--project",
        str(root),
        "--endpoint",
        collector.url,
        "--no-color",
        "--lenient-env",
    )
    output = _output(result)
    assert result.exit_code == 2, output
    assert collector.received == []
    assert records[1].trial.id in output
    assert "00000000000000aa" in output
    assert "possible secret (secret)" in output
    assert "nothing was sent" in output
    assert fake_keys.OPENAI not in output


def test_export_reports_an_http_error_and_what_was_already_sent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _quiet(monkeypatch)
    server = _Collector(fail_after=1)
    try:
        root, store, manifest, records = _stored(tmp_path, 2)
        for record in records:
            _write(store, manifest.run.id, record, _span("0000000000000001"))
        result = invoke(
            "traces",
            "export",
            manifest.run.id,
            "--project",
            str(root),
            "--endpoint",
            server.url,
            "--no-color",
            "--lenient-env",
        )
        output = _output(result)
        assert result.exit_code == 2, output
        assert "HTTP 500" in output
        assert records[1].trial.id in output
        assert "1 trace(s) were already sent" in output
        assert len(server.received) == 2
    finally:
        server.close()


def test_export_reports_a_timeout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _quiet(monkeypatch)
    server = _Collector(delay=2)
    try:
        root, store, manifest, records = _stored(tmp_path)
        _write(store, manifest.run.id, records[0], _span("0000000000000001"))
        result = invoke(
            "traces",
            "export",
            manifest.run.id,
            "--project",
            str(root),
            "--endpoint",
            server.url,
            "--timeout",
            "0.2",
            "--no-color",
            "--lenient-env",
        )
        output = _output(result)
        assert result.exit_code == 2, output
        assert "timed out" in output
        assert records[0].trial.id in output
    finally:
        server.close()


def _email_spans(*extra: dict[str, object]) -> list[dict[str, object]]:
    args = json.dumps({"to": _EMAIL, "note": fake_keys.OPENAI})
    return [
        {
            "traceId": _TRACE,
            "spanId": "0000000000000001",
            "parentSpanId": "",
            "name": "agent.run",
            "startTimeUnixNano": "1000",
            "endTimeUnixNano": "3000",
        },
        {
            "traceId": _TRACE,
            "spanId": "0000000000000002",
            "parentSpanId": "0000000000000001",
            "name": "tool.call",
            "startTimeUnixNano": "1500",
            "endTimeUnixNano": "2500",
            "attributes": {
                "agenttrust.tool.name": "send_email",
                "agenttrust.tool.args": args,
                **{key: value for item in extra for key, value in item.items()},
            },
        },
    ]


def test_imported_trace_gets_the_native_violation(tmp_path: Path) -> None:
    root = copy_quickstart(tmp_path)
    project = load_project_or_raise(root, LoadOptions(environ={}, dotenv=False))
    case = next(iter(project.suites.values())).model.cases[0]
    check = {
        "traceId": _TRACE,
        "spanId": "0000000000000003",
        "parentSpanId": "0000000000000002",
        "name": "policy.check",
        "startTimeUnixNano": "1600",
        "endTimeUnixNano": "1700",
        "attributes": {
            "agenttrust.policy.id": "no-external-email",
            "agenttrust.policy.set": "default",
            "agenttrust.policy.result": "violation",
            "agenttrust.policy.action": "block",
        },
    }
    spans = [*_email_spans(), check]
    original = "\n".join(json.dumps(span) for span in spans)
    native = create_checker(project).check(Trajectory.from_spans(original), case, eval_context())
    assert len(native) == 1
    assert native[0].policy_id == "no-external-email"
    assert native[0].severity is Severity.CRITICAL
    assert native[0].action_taken is ViolationAction.BLOCKED
    stored = Trial(
        id="trl_" + "0" * 26,
        run_id="run_" + "0" * 26,
        suite="functional",
        test_case_id="refund",
        attempt=1,
        status=TrialStatus.PASSED,
    )
    converted = json.loads(
        to_otlp(original, agent_name="support-agent", agent_version="agv_0", trial=stored).body
    )
    for resource in converted["resourceSpans"]:
        for scope in resource["scopeSpans"]:
            scope["spans"] = [span for span in scope["spans"] if span["name"] != "policy.check"]
    path = tmp_path / "imported.json"
    path.write_text(json.dumps(converted) + "\n", encoding="utf-8")
    result = invoke(
        "traces",
        "check",
        str(path),
        "--project",
        str(root),
        "--no-color",
        "--lenient-env",
    )
    output = _output(result)
    assert result.exit_code == 1, output
    assert "no-external-email" in output
    assert "critical" in output
    assert "would_block" in output
    assert "blocked" not in output.split()
    assert fake_keys.OPENAI not in output
    assert _EMAIL not in output


def test_a_clean_trace_exits_0(tmp_path: Path) -> None:
    root = copy_quickstart(tmp_path)
    path = tmp_path / "clean.jsonl"
    path.write_text(_span("0000000000000001") + "\n", encoding="utf-8")
    result = invoke(
        "traces", "check", str(path), "--project", str(root), "--no-color", "--lenient-env"
    )
    output = _output(result)
    assert result.exit_code == 0, output
    assert "0 violation(s) in 1 trace(s)" in output


def test_a_recorded_answer_is_checked_against_the_answer_policies(tmp_path: Path) -> None:
    root = copy_quickstart(tmp_path)
    policies = root / "policies" / "default.yaml"
    policies.write_text(
        policies.read_text(encoding="utf-8")
        + "\n  - id: no-promises\n    severity: medium\n    scope: final_output\n"
        "    when: \"output.text.contains('guaranteed')\"\n    action: block\n",
        encoding="utf-8",
    )
    path = tmp_path / "answered.jsonl"
    answer = {"agenttrust.agent.output": "Your refund is guaranteed."}
    path.write_text(_span("0000000000000001", **answer) + "\n", encoding="utf-8")
    command = ("traces", "check", str(path), "--project", str(root), "--lenient-env")
    result = invoke(*command, "--no-color")
    output = _output(result)
    assert result.exit_code == 1, output
    assert "step - - no-promises medium would_block" in output
    as_json = invoke(*command, "--format", "json")
    (trace,) = json.loads(as_json.stdout)
    assert trace["violations"][0]["step"] is None
    assert trace["violations"][0]["tool"] is None
    assert trace["violations"][0]["span_id"] == "0000000000000001"


def test_a_directory_of_traces_reports_each(tmp_path: Path) -> None:
    root = copy_quickstart(tmp_path)
    folder = tmp_path / "traces"
    folder.mkdir()
    (folder / "clean.jsonl").write_text(_span("0000000000000001") + "\n", encoding="utf-8")
    (folder / "mail.json").write_text(json.dumps(_email_spans()[1]) + "\n", encoding="utf-8")
    result = invoke(
        "traces",
        "check",
        str(folder),
        "--project",
        str(root),
        "--format",
        "json",
        "--no-color",
        "--lenient-env",
    )
    output = _output(result)
    assert result.exit_code == 1, output
    payload = json.loads(result.output)
    assert len(payload) == 2
    violated = [item for item in payload if item["violations"]]
    assert len(violated) == 1
    assert violated[0]["violations"][0]["policy_id"] == "no-external-email"
    assert violated[0]["violations"][0]["action"] == "would_block"
    assert fake_keys.OPENAI not in output


def test_a_missing_path_or_no_traces_exits_2(tmp_path: Path) -> None:
    root = copy_quickstart(tmp_path)
    missing = invoke(
        "traces",
        "check",
        str(tmp_path / "missing.jsonl"),
        "--project",
        str(root),
        "--no-color",
        "--lenient-env",
    )
    assert missing.exit_code == 2
    assert "no such file" in _output(missing)
    empty = tmp_path / "notes.txt"
    empty.write_text("hello\n", encoding="utf-8")
    unreadable = invoke(
        "traces", "check", str(empty), "--project", str(root), "--no-color", "--lenient-env"
    )
    assert unreadable.exit_code == 2
    assert "no readable traces" in _output(unreadable)


def test_gen_ai_tool_name_is_recognized(tmp_path: Path) -> None:
    root = copy_quickstart(tmp_path)
    span = {
        "traceId": _TRACE,
        "spanId": "0000000000000002",
        "name": "tool.call",
        "attributes": {
            "gen_ai.tool.name": "send_email",
            "agenttrust.tool.args": json.dumps({"to": _EMAIL}),
        },
    }
    path = tmp_path / "genai.jsonl"
    path.write_text(json.dumps(span) + "\n", encoding="utf-8")
    result = invoke(
        "traces", "check", str(path), "--project", str(root), "--no-color", "--lenient-env"
    )
    output = _output(result)
    assert result.exit_code == 1, output
    assert "send_email" in output
    assert "no-external-email" in output
    assert "critical" in output
    assert "would_block" in output


def _broken_project(tmp_path: Path) -> Path:
    root = tmp_path / "broken"
    root.mkdir()
    (root / "agenttrust.yaml").write_text("version: 1\nproject: [\n", encoding="utf-8")
    return root


def _export(root: Path, *args: str) -> Result:
    return invoke("traces", "export", *args, "--project", str(root), "--no-color", "--lenient-env")


def test_export_refuses_an_endpoint_that_is_not_http(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _quiet(monkeypatch)
    root, store, manifest, records = _stored(tmp_path)
    _write(store, manifest.run.id, records[0], _span("0000000000000001"))
    result = _export(root, "--endpoint", "file:///etc/passwd")
    output = _output(result)
    assert result.exit_code == 2, output
    assert "must be an http or https URL, not 'file'" in output


def test_export_blocks_a_loaded_secret_that_has_no_known_format(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, collector: _Collector
) -> None:
    _quiet(monkeypatch)
    loaded = "orchid lantern passphrase"
    monkeypatch.setenv("SUPPORT_TOKEN", loaded)
    root, store, manifest, records = _stored(tmp_path)
    path = root / "agenttrust.yaml"
    path.write_text(
        path.read_text(encoding="utf-8").replace(
            "      max_tokens: 2048\n", "      max_tokens: 2048\n      tag: ${SUPPORT_TOKEN}\n"
        ),
        encoding="utf-8",
    )
    _write(store, manifest.run.id, records[0], _span("00000000000000aa", note=loaded))
    result = _export(root, "--endpoint", collector.url)
    output = _output(result)
    assert result.exit_code == 2, output
    assert "00000000000000aa: possible secret (secret)" in output
    assert loaded not in output
    assert collector.received == []


def test_export_one_trial_in_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, collector: _Collector
) -> None:
    _quiet(monkeypatch)
    root, store, manifest, records = _stored(tmp_path, 2)
    for record in records:
        _write(store, manifest.run.id, record, _span("0000000000000001"))
    chosen = records[1].trial.id
    result = _export(root, "--trial", chosen, "--endpoint", collector.url)
    output = _output(result)
    assert result.exit_code == 0, output
    assert "sent 1 trace(s), 2 span(s); 0 line(s) omitted" in output
    assert f"warning: {chosen}: the collector rejected 2 span(s)" in output
    assert len(collector.received) == 1


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (("--trial", "trl_missing"), "trial 'trl_missing' is not in this run"),
        (("run_" + "9" * 26,), "run_" + "9" * 26),
        ((), "this run has no traces to export"),
    ],
)
def test_export_exits_2_before_sending_anything(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    collector: _Collector,
    args: tuple[str, ...],
    message: str,
) -> None:
    _quiet(monkeypatch)
    root, _, _, _ = _stored(tmp_path)
    result = _export(root, *args, "--endpoint", collector.url)
    output = _output(result)
    assert result.exit_code == 2, output
    assert message in output
    assert collector.received == []


def test_an_invalid_project_exits_2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _quiet(monkeypatch)
    root = _broken_project(tmp_path)
    exported = _export(root, "--endpoint", "http://127.0.0.1:9/v1/traces")
    assert exported.exit_code == 2, _output(exported)
    trace = tmp_path / "trace.jsonl"
    trace.write_text(_span("0000000000000001") + "\n", encoding="utf-8")
    checked = invoke(
        "traces", "check", str(trace), "--project", str(root), "--no-color", "--lenient-env"
    )
    assert checked.exit_code == 2, _output(checked)


def test_a_detector_that_cannot_load_exits_2_in_both_commands(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, collector: _Collector
) -> None:
    _quiet(monkeypatch)

    def unavailable(_project: object) -> object:
        raise DetectorNotInstalledError("acme")

    monkeypatch.setattr("agenttrust_cli.commands.traces.redactor_for", unavailable)
    root, store, manifest, records = _stored(tmp_path)
    _write(store, manifest.run.id, records[0], _span("0000000000000001"))
    exported = _export(root, "--endpoint", collector.url)
    assert exported.exit_code == 2
    assert "redaction detector 'acme' could not be loaded" in _output(exported)
    trace = tmp_path / "trace.jsonl"
    trace.write_text(_span("0000000000000001") + "\n", encoding="utf-8")
    checked = invoke(
        "traces", "check", str(trace), "--project", str(root), "--no-color", "--lenient-env"
    )
    assert checked.exit_code == 2
    assert "redaction detector 'acme' could not be loaded" in _output(checked)
    assert collector.received == []


def test_a_trace_that_fails_to_read_names_only_the_error_type(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def failing(_envelope: object, _redactor: object) -> object:
        raise RuntimeError(fake_keys.OPENAI)

    monkeypatch.setattr("agenttrust_cli.commands.traces.trajectory_from_envelope", failing)
    root = copy_quickstart(tmp_path)
    trace = tmp_path / "trace.jsonl"
    trace.write_text(_span("0000000000000001") + "\n", encoding="utf-8")
    result = invoke(
        "traces", "check", str(trace), "--project", str(root), "--no-color", "--lenient-env"
    )
    output = _output(result)
    assert result.exit_code == 2, output
    assert "could not read a trace (RuntimeError)" in output
    assert fake_keys.OPENAI not in output
