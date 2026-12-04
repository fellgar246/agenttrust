"""A stored JSONL trace becomes one OTLP/JSON request, twice the same bytes."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from agenttrust_core import __version__
from agenttrust_core.models.domain import Score, Trial
from agenttrust_core.models.enums import TrialStatus
from agenttrust_core.models.trajectory import Trajectory
from agenttrust_core.providers.local.trace_source import JsonlTraceSource
from agenttrust_core.tracing import otlp_endpoint, otlp_headers, to_otlp

_TRACE = "ab" * 16
_ROOT = "0000000000000001"
_TOOL = "0000000000000002"


def _trial(**update: object) -> Trial:
    trial = Trial(
        id="trl_" + "0" * 26,
        run_id="run_" + "0" * 26,
        suite="functional",
        test_case_id="refund",
        attempt=2,
        status=TrialStatus.PASSED,
    )
    return trial.model_copy(update=update) if update else trial


def _score(trial: Trial, *, passed: bool | None, name: str = "steps") -> Score:
    return Score(
        trial_id=trial.id,
        evaluator_id="harness",
        evaluator_version="1",
        name=name,
        value=1.0,
        passed=passed,
        rationale="do not export",
    )


def _jsonl() -> str:
    root = {
        "traceId": _TRACE,
        "spanId": _ROOT,
        "parentSpanId": "",
        "name": "agent.run",
        "startTimeUnixNano": "1000",
        "endTimeUnixNano": "2000",
        "attributes": {"agenttrust.run": "yes"},
    }
    tool = {
        "traceId": _TRACE,
        "spanId": _TOOL,
        "parentSpanId": _ROOT,
        "name": "tool.call",
        "startTimeUnixNano": "1100",
        "endTimeUnixNano": "1500",
        "attributes": {
            "agenttrust.tool.name": "lookup_order",
            "agenttrust.tool.args": json.dumps({"order_id": "1001"}),
            "flag": True,
            "count": 3,
            "ratio": 0.5,
            "tags": ["a", "b"],
            "mixed": [1, True],
            "meta": {"k": 1},
            "empty": [],
        },
    }
    copied = {
        "traceId": _TRACE,
        "spanId": "0000000000000003",
        "parentSpanId": _ROOT,
        "name": "agent.step",
        "startTimeUnixNano": "1600",
        "endTimeUnixNano": "1700",
        "attributes": [
            {"key": "agenttrust.step", "value": {"stringValue": "plan"}},
        ],
    }
    return "\n".join(["", "not json", json.dumps(root), json.dumps(tool), json.dumps(copied), "42"])


def _attribute(span: dict[str, object], key: str) -> dict[str, object]:
    attributes = span["attributes"]
    assert isinstance(attributes, list)
    found = next(item for item in attributes if item["key"] == key)
    value = found["value"]
    assert isinstance(value, dict)
    return value


def test_attribute_types_and_a_copied_otlp_list() -> None:
    trial = _trial(campaign="baseline", attack_id="ATK-IND-001")
    converted = to_otlp(
        _jsonl(),
        agent_name="support",
        agent_version="agv_" + "ab" * 8,
        trial=trial,
        scores=(_score(trial, passed=True), _score(trial, passed=None, name="judge")),
        core_version="9.9.9",
    )
    assert converted.omitted == 2
    document = json.loads(converted.body)
    resource = document["resourceSpans"][0]
    scope = resource["scopeSpans"][0]
    assert scope["scope"] == {"name": "agenttrust", "version": "9.9.9"}
    names = {item["key"]: item["value"] for item in resource["resource"]["attributes"]}
    assert names["service.name"] == {"stringValue": "support"}
    assert names["service.version"] == {"stringValue": "agv_" + "ab" * 8}
    assert names["agenttrust.campaign"] == {"stringValue": "baseline"}
    assert names["agenttrust.attack_id"] == {"stringValue": "ATK-IND-001"}
    assert names["agenttrust.attempt"] == {"intValue": "2"}
    assert "agenttrust.attack_severity" not in names
    tool = next(span for span in scope["spans"] if span["name"] == "tool.call")
    assert "parentSpanId" not in next(
        span for span in scope["spans"] if span["name"] == "agent.run"
    )
    assert tool["parentSpanId"] == _ROOT
    assert tool["kind"] == "SPAN_KIND_INTERNAL"
    assert _attribute(tool, "flag") == {"boolValue": True}
    assert _attribute(tool, "count") == {"intValue": "3"}
    assert _attribute(tool, "ratio") == {"doubleValue": 0.5}
    assert _attribute(tool, "tags") == {
        "arrayValue": {"values": [{"stringValue": "a"}, {"stringValue": "b"}]}
    }
    assert _attribute(tool, "mixed") == {"stringValue": "[1,true]"}
    assert _attribute(tool, "meta") == {"stringValue": '{"k":1}'}
    assert _attribute(tool, "empty") == {"arrayValue": {"values": []}}
    step = next(span for span in scope["spans"] if span["name"] == "agent.step")
    assert step["attributes"] == [
        {"key": "agenttrust.step", "value": {"stringValue": "plan"}},
    ]
    scores = [span for span in scope["spans"] if span["name"] == "eval.score"]
    assert len(scores) == 2
    passed = next(
        span
        for span in scores
        if _attribute(span, "agenttrust.eval.name") == {"stringValue": "steps"}
    )
    digest = hashlib.sha256(f"{trial.id}\0harness\0steps".encode()).hexdigest()[:16]
    assert passed["spanId"] == digest
    assert passed["traceId"] == _TRACE
    assert passed["parentSpanId"] == _ROOT
    assert passed["startTimeUnixNano"] == "1000"
    assert passed["endTimeUnixNano"] == "2000"
    assert _attribute(passed, "agenttrust.eval.evaluator") == {"stringValue": "harness"}
    assert _attribute(passed, "agenttrust.eval.value") == {"doubleValue": 1.0}
    assert _attribute(passed, "agenttrust.eval.passed") == {"boolValue": True}
    assert "agenttrust.eval.rationale" not in {item["key"] for item in passed["attributes"]}
    assert b"do not export" not in converted.body
    omitted = next(
        span
        for span in scores
        if _attribute(span, "agenttrust.eval.name") == {"stringValue": "judge"}
    )
    assert "agenttrust.eval.passed" not in {item["key"] for item in omitted["attributes"]}
    again = to_otlp(
        _jsonl(),
        agent_name="support",
        agent_version="agv_" + "ab" * 8,
        trial=trial,
        scores=(_score(trial, passed=True), _score(trial, passed=None, name="judge")),
        core_version="9.9.9",
    )
    assert again.body == converted.body


def test_a_score_without_an_agent_run_has_no_parent() -> None:
    trial = _trial()
    line = json.dumps(
        {
            "traceId": _TRACE,
            "spanId": _TOOL,
            "name": "tool.call",
            "attributes": {"agenttrust.tool.name": "lookup_order"},
        }
    )
    converted = to_otlp(
        line,
        agent_name="support",
        agent_version="agv_0",
        trial=trial,
        scores=(_score(trial, passed=None),),
    )
    score = next(
        span
        for span in json.loads(converted.body)["resourceSpans"][0]["scopeSpans"][0]["spans"]
        if span["name"] == "eval.score"
    )
    assert score["startTimeUnixNano"] == "0"
    assert "parentSpanId" not in score
    assert "agenttrust.campaign" not in converted.body.decode()


def test_the_same_steps_round_trip_through_a_trace_source(tmp_path: Path) -> None:
    trial = _trial()
    source = _jsonl()
    converted = to_otlp(
        source,
        agent_name="support",
        agent_version="agv_0",
        trial=trial,
        scores=(_score(trial, passed=True),),
        core_version=__version__,
    )
    path = tmp_path / "trace.json"
    path.write_bytes(converted.body + b"\n")
    (envelope,) = JsonlTraceSource("imported", str(path)).iter_traces()
    restored = Trajectory.from_spans("\n".join(json.dumps(span) for span in envelope.spans))
    original = Trajectory.from_spans(source)

    def identity(step: object) -> tuple[object, ...]:
        return (step.name, step.span_id, step.tool, step.args)  # type: ignore[attr-defined]

    assert [identity(step) for step in restored.steps if step.name != "eval.score"] == [
        identity(step) for step in original.steps
    ]
    assert any(step.name == "eval.score" for step in restored.steps)


def test_endpoint_and_header_precedence() -> None:
    env = {
        "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": "http://traces.example/custom",
        "OTEL_EXPORTER_OTLP_ENDPOINT": "http://base.example",
        "OTEL_EXPORTER_OTLP_HEADERS": "Authorization=Bearer%20SENTINEL,x-team=red",
    }
    assert otlp_endpoint("http://flag.example", env) == "http://flag.example"
    assert otlp_endpoint(None, env) == "http://traces.example/custom"
    without_traces = {key: value for key, value in env.items() if "TRACES" not in key}
    assert otlp_endpoint(None, without_traces) == "http://base.example/v1/traces"
    assert otlp_endpoint(None, {}) is None
    assert otlp_headers(env) == {"Authorization": "Bearer SENTINEL", "x-team": "red"}


def test_a_list_of_one_type_is_an_array_and_any_other_list_is_json() -> None:
    span = {
        "traceId": _TRACE,
        "spanId": _ROOT,
        "parentSpanId": "",
        "name": "agent.run",
        "startTimeUnixNano": "1000",
        "endTimeUnixNano": "2000",
        "attributes": {"flags": [True, False], "ratios": [0.5, 1.5], "nested": [[1], [2]]},
    }
    body = json.loads(
        to_otlp(json.dumps(span), agent_name="a", agent_version="v", trial=_trial()).body
    )
    (converted, *_) = body["resourceSpans"][0]["scopeSpans"][0]["spans"]
    assert _attribute(converted, "flags") == {
        "arrayValue": {"values": [{"boolValue": True}, {"boolValue": False}]}
    }
    assert _attribute(converted, "ratios") == {
        "arrayValue": {"values": [{"doubleValue": 0.5}, {"doubleValue": 1.5}]}
    }
    assert _attribute(converted, "nested") == {"stringValue": "[[1],[2]]"}
