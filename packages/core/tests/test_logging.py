"""Log lines lose known key formats and headers, and keep run identifiers."""

from __future__ import annotations

import logging

import fake_keys

from agenttrust_core.logging import RedactionFilter
from agenttrust_core.models.ids import new_id
from agenttrust_core.redaction import REDACTED_SECRET, LayeredRedactor, Redactor


def test_an_unloaded_api_key_in_a_log_line_is_redacted_and_the_run_id_stays() -> None:
    run_id = new_id("run")
    record = logging.LogRecord(
        "agenttrust.harness",
        logging.INFO,
        __file__,
        1,
        "run %s called with %s",
        (run_id, fake_keys.OPENAI),
        None,
    )
    assert RedactionFilter(LayeredRedactor(Redactor())).filter(record)
    assert isinstance(record.msg, str)
    assert fake_keys.OPENAI not in record.msg
    assert REDACTED_SECRET in record.msg
    assert run_id in record.msg


def test_a_failing_redactor_does_not_escape_the_log_filter() -> None:
    class Broken:
        def redact(self, text: str) -> str:
            raise RuntimeError(text)

    record = logging.LogRecord("agenttrust", logging.INFO, __file__, 1, "secret line", (), None)
    assert RedactionFilter(Broken()).filter(record)  # type: ignore[arg-type]
    assert record.msg == "log redaction failed"
    assert record.exc_text is None
