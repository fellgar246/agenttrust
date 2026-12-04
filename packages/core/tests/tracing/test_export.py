"""``send_run``: what is scanned, what is sent, and how a failed request is reported."""

from __future__ import annotations

import io
import json
import urllib.error
from collections.abc import Mapping
from typing import BinaryIO, cast

import pytest

from agenttrust_core.errors import ObjectNotFoundError
from agenttrust_core.models.domain import Trial, TrialRecord
from agenttrust_core.models.enums import TrialStatus
from agenttrust_core.redaction import Redactor
from agenttrust_core.store.base import ResultStore
from agenttrust_core.tracing import (
    ExportBlockedError,
    ExportFailedError,
    ExportResult,
    UnsupportedEndpointError,
    send_run,
)

_RUN = "run_" + "0" * 26
_URL = "http://collector.test/v1/traces"
# No known format and low entropy: only the project's loaded value can catch it.
_LOADED_VALUE = 'orchid "lantern" passphrase'

Reply = tuple[int, bytes] | BaseException


class _Store:
    def __init__(self, traces: Mapping[str, str]) -> None:
        self._traces = dict(traces)
        self.opened: list[str] = []

    def open_trace(self, run_id: str, trial_id: str) -> BinaryIO:
        self.opened.append(trial_id)
        if trial_id not in self._traces:
            raise ObjectNotFoundError(trial_id)
        return io.BytesIO(self._traces[trial_id].encode())


class _Post:
    def __init__(self, *replies: Reply) -> None:
        self._replies = list(replies)
        self.bodies: list[bytes] = []

    def __call__(
        self, endpoint: str, body: bytes, headers: Mapping[str, str], timeout: float
    ) -> tuple[int, bytes]:
        self.bodies.append(body)
        reply = self._replies.pop(0) if self._replies else (200, b"{}")
        if isinstance(reply, BaseException):
            raise reply
        return reply


def _record(index: int) -> TrialRecord:
    trial = Trial(
        id=f"trl_{index:026d}",
        run_id=_RUN,
        suite="functional",
        test_case_id="refund",
        attempt=1,
        status=TrialStatus.PASSED,
    )
    return TrialRecord(trial=trial)


def _trace(span_id: str = "0000000000000001", **attributes: object) -> str:
    span = {
        "traceId": "ab" * 16,
        "spanId": span_id,
        "parentSpanId": "",
        "name": "agent.run",
        "startTimeUnixNano": "1000",
        "endTimeUnixNano": "2000",
        "attributes": attributes,
    }
    return json.dumps(span) + "\n"


def _send(
    store: _Store,
    records: tuple[TrialRecord, ...],
    post: _Post,
    *,
    endpoint: str = _URL,
    known: Redactor | None = None,
) -> ExportResult:
    return send_run(
        cast(ResultStore, store),
        _RUN,
        records,
        agent_name="support-bot",
        agent_version="agv_1",
        endpoint=endpoint,
        headers={},
        known=known,
        post=post,
    )


def test_a_loaded_secret_without_a_known_format_stops_the_whole_export() -> None:
    records = (_record(1), _record(2))
    args = json.dumps({"passphrase": _LOADED_VALUE})
    traces = {
        records[0].trial.id: _trace(),
        records[1].trial.id: _trace("00000000000000aa", **{"agenttrust.tool.args": args}),
    }
    unguarded = _Post()
    assert _send(_Store(traces), records, unguarded).traces == 2
    # The body holds the value escaped twice, so a plain substring search misses it.
    assert _LOADED_VALUE.encode() not in unguarded.bodies[1]

    guarded = _Post()
    with pytest.raises(ExportBlockedError) as blocked:
        _send(_Store(traces), records, guarded, known=Redactor([_LOADED_VALUE]))
    assert guarded.bodies == []
    assert (blocked.value.trial_id, blocked.value.span_id, blocked.value.kind) == (
        records[1].trial.id,
        "00000000000000aa",
        "secret",
    )
    assert _LOADED_VALUE not in str(blocked.value)


@pytest.mark.parametrize(
    ("endpoint", "scheme"),
    [
        ("file:///etc/passwd", "file"),
        ("ftp://collector.test/v1/traces", "ftp"),
        ("collector.test:4318/v1/traces", "collector.test"),
        ("/v1/traces", ""),
    ],
)
def test_only_http_and_https_endpoints_are_accepted(endpoint: str, scheme: str) -> None:
    store = _Store({_record(1).trial.id: _trace()})
    post = _Post()
    with pytest.raises(UnsupportedEndpointError) as refused:
        _send(store, (_record(1),), post, endpoint=endpoint)
    assert refused.value.scheme == scheme
    assert store.opened == []
    assert post.bodies == []


def test_an_upper_case_https_scheme_is_accepted() -> None:
    post = _Post()
    store = _Store({_record(1).trial.id: _trace()})
    assert _send(store, (_record(1),), post, endpoint="HTTPS://collector.test/v1").traces == 1


def test_a_trial_without_a_stored_trace_is_skipped() -> None:
    records = (_record(1), _record(2))
    post = _Post()
    result = _send(_Store({records[1].trial.id: _trace()}), records, post)
    assert (result.traces, len(post.bodies)) == (1, 1)


@pytest.mark.parametrize(
    ("error", "detail"),
    [
        (urllib.error.URLError("connection refused"), "connection refused"),
        (ConnectionResetError(54, "Connection reset by peer"), "Connection reset by peer"),
        (OSError(), "network error"),
    ],
)
def test_a_network_error_names_the_trial_and_what_was_already_sent(
    error: OSError, detail: str
) -> None:
    records = (_record(1), _record(2))
    store = _Store({record.trial.id: _trace() for record in records})
    with pytest.raises(ExportFailedError) as failed:
        _send(store, records, _Post((200, b"{}"), error))
    assert (failed.value.trial_id, failed.value.detail, failed.value.sent) == (
        records[1].trial.id,
        detail,
        1,
    )


@pytest.mark.parametrize(
    ("payload", "warning"),
    [
        (b"", None),
        (b"not json", None),
        (b"[]", None),
        (b'{"partialSuccess": "none"}', None),
        (b'{"partialSuccess": {}}', None),
        (b'{"partialSuccess": {"rejectedSpans": 0}}', None),
        (b'{"partialSuccess": {"rejectedSpans": "-1"}}', None),
        (b'{"partialSuccess": {"rejectedSpans": "3"}}', "the collector rejected 3 span(s)"),
    ],
)
def test_only_rejected_spans_become_a_warning(payload: bytes, warning: str | None) -> None:
    record = _record(1)
    result = _send(_Store({record.trial.id: _trace()}), (record,), _Post((200, payload)))
    expected = () if warning is None else (f"{record.trial.id}: {warning}",)
    assert result.warnings == expected
