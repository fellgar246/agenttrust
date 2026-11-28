"""Exact-value redaction, in clear and in the encodings a secret takes inside other data."""

from __future__ import annotations

import base64
import json
import logging
import sys
import threading
from urllib.parse import quote, quote_plus

from hypothesis import given
from hypothesis import strategies as st

from agenttrust_core.logging import RedactionFilter
from agenttrust_core.redaction import REDACTED, Redactor, encoded_forms

SECRET = 'sk-AT-CANARY-"quoted"/plus+\u00e9'  # noqa: S105 - synthetic canary


def test_redacts_clear_json_url_and_base64_forms() -> None:
    redactor = Redactor([SECRET])
    samples = [
        f"key={SECRET};",
        json.dumps({"key": SECRET}),
        json.dumps({"key": SECRET}, ensure_ascii=False),
        json.dumps({"args": json.dumps({"key": SECRET})}),
        f"https://x.example.com/?k={quote(SECRET, safe='')}",
        f"form=a&k={quote_plus(SECRET)}",
        base64.b64encode(SECRET.encode()).decode(),
        base64.urlsafe_b64encode(b"Authorization: " + SECRET.encode()).decode(),
    ]
    for sample in samples:
        redacted = redactor.redact(sample)
        assert REDACTED in redacted, sample
        assert not any(form in redacted for form in encoded_forms(SECRET)), sample


def test_redacts_bytes() -> None:
    redactor = Redactor([SECRET])
    data = b'{"trace": "' + SECRET.encode() + b'"}\n' + base64.b64encode(SECRET.encode())
    redacted = redactor.redact_bytes(data)
    assert SECRET.encode() not in redacted
    assert base64.b64encode(SECRET.encode()) not in redacted
    assert redacted.count(REDACTED.encode()) == 2


@given(
    secret=st.text(min_size=6, max_size=40).filter(lambda s: s.strip() == s and s),
    prefix=st.binary(max_size=10),
    suffix=st.binary(max_size=10),
)
def test_base64_of_surrounding_data_is_found(secret: str, prefix: bytes, suffix: bytes) -> None:
    encoded = base64.b64encode(prefix + secret.encode() + suffix).decode()
    urlsafe = base64.urlsafe_b64encode(prefix + secret.encode() + suffix).decode()
    forms = encoded_forms(secret)
    assert any(form in encoded for form in forms)
    assert any(form in urlsafe for form in forms)


def test_encoded_forms_drop_fragments_too_short_to_match_safely() -> None:
    forms = encoded_forms("abc")
    assert "abc" not in forms
    assert forms == {"YWJj"}  # the only base64 form with at least four characters


def test_short_and_empty_values_are_ignored() -> None:
    redactor = Redactor(["", "abc"])
    assert not redactor
    assert len(redactor) == 0
    assert redactor.redact("abc abc") == "abc abc"
    assert redactor.redact_bytes(b"abc") == b"abc"


def test_values_can_be_added_later_and_repr_hides_them() -> None:
    redactor = Redactor(placeholder="***")
    redactor.add("first-secret")
    redactor.add("first-secret", "second-secret")
    assert len(redactor) == 2
    assert redactor.redact("first-secret second-secret") == "*** ***"
    assert repr(redactor) == "Redactor(values=2)"
    assert "secret" not in repr(redactor)


def test_longer_values_are_replaced_first() -> None:
    redactor = Redactor(["token", "token-extended"])
    assert redactor.redact("token-extended token") == f"{REDACTED} {REDACTED}"


def test_concurrent_additions() -> None:
    redactor = Redactor()
    threads = [threading.Thread(target=redactor.add, args=(f"value-{n:04d}",)) for n in range(20)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(redactor) == 20
    assert redactor.redact("value-0007") == REDACTED


# ---------------------------------------------------------------- logging


class _Collect(logging.Handler):
    def __init__(self, redactor: Redactor) -> None:
        super().__init__()
        self.setFormatter(logging.Formatter("%(message)s"))
        self.addFilter(RedactionFilter(redactor))
        self.lines: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(self.format(record))


def _logger(handler: logging.Handler) -> logging.Logger:
    logger = logging.getLogger("agenttrust.test.redaction")
    logger.handlers = [handler]
    logger.propagate = False
    logger.setLevel(logging.DEBUG)
    return logger


def test_log_messages_arguments_tracebacks_and_stacks_are_redacted() -> None:
    handler = _Collect(Redactor([SECRET]))
    log = _logger(handler)
    log.warning("calling with %s", SECRET)
    log.info(f"inline {SECRET}")
    try:
        raise RuntimeError(f"failed with {SECRET}")
    except RuntimeError:
        log.exception("request failed")
    log.info("where", stack_info=True, extra={"unused": SECRET})
    output = "\n".join(handler.lines)
    assert SECRET not in output
    assert output.count(REDACTED) >= 3
    assert f"RuntimeError: failed with {REDACTED}" in output
    assert "Stack (most recent call last)" in output


def test_preformatted_traceback_is_redacted() -> None:
    handler = _Collect(Redactor([SECRET]))
    record = logging.LogRecord("x", logging.ERROR, __file__, 1, "boom", None, sys.exc_info())
    record.exc_text = f"Traceback: {SECRET}"
    record.stack_info = None
    assert handler.filter(record)
    assert record.exc_text == f"Traceback: {REDACTED}"


def test_filter_without_secrets_leaves_records_alone() -> None:
    handler = _Collect(Redactor())
    log = _logger(handler)
    log.warning("value %s and %d", "x", 3)
    assert handler.lines == ["value x and 3"]
