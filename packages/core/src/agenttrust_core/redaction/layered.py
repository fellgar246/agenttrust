"""Apply the redaction layers in order.

Exact values first, then authentication headers, then known key formats, then entropy.
Entropy runs only when the caller says the text is a payload. A canary passed in
``keep`` — and every encoding ``encoded_forms`` produces for it — is left in place by
every layer except the exact-value one: a planted value that is also a loaded secret
is a secret.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Protocol

from agenttrust_core.models.base import JsonValue
from agenttrust_core.models.config.manifest import RedactionConfig
from agenttrust_core.redaction.detectors import (
    BoundDetector,
    may_hold_secret,
    redact_entropy,
    redact_header_text,
    redact_json_headers,
    redact_marked,
    redact_patterns,
)
from agenttrust_core.redaction.pii import credit_card_spans, email_spans
from agenttrust_core.redaction.values import Redactor, encoded_forms

__all__ = ["LayeredRedactor", "RedactionRules"]


_Leaf = Callable[[str], str]


class _ExtraRedactor(Protocol):
    """The optional last layer. ``TraceRedactor`` in the harness is this shape."""

    def redact(self, text: str) -> str: ...

    def redact_bytes(self, data: bytes) -> bytes: ...


# What an earlier layer wrote. A later layer must not rewrite it. Names may contain
# a hyphen (``internal-token``); the built-in types do not.
_MARKER_ONLY = re.compile(r"\[REDACTED(?::[A-Za-z0-9_-]+)?\]")

_PII = {"email": email_spans, "credit_card": credit_card_spans}


@dataclass(slots=True)
class RedactionRules:
    """The project layers. Mutable so the CLI redactor can pick them up after load."""

    entropy: bool = True
    patterns: tuple[tuple[str, re.Pattern[str]], ...] = ()
    pii: frozenset[str] = field(default_factory=frozenset)
    detectors: tuple[BoundDetector, ...] = ()


def _marker_only(text: str) -> bool:
    return _MARKER_ONLY.fullmatch(text.strip()) is not None


def _json_container(text: str) -> JsonValue | None:
    """A JSON object or array encoded as text, or ``None`` when it is not one."""
    stripped = text.lstrip()
    if not stripped.startswith(("{", "[")):
        return None
    try:
        # Text that starts with ``{`` or ``[`` and parses is an object or an array.
        value: JsonValue = json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        return None
    return value


def _open(value: JsonValue) -> JsonValue:
    """Parse every JSON object or array that is stored as text, so its keys are keys."""
    if isinstance(value, str):
        parsed = _json_container(value)
        return value if parsed is None else _open(parsed)
    if isinstance(value, list):
        return [_open(item) for item in value]
    if isinstance(value, dict):
        return {key: _open(item) for key, item in value.items()}
    return value


def _close(original: JsonValue, walked: JsonValue) -> JsonValue:
    """Put opened JSON strings back, keeping the original text when nothing changed."""
    if isinstance(original, str):
        parsed = _json_container(original)
        if parsed is None or not isinstance(walked, dict | list):
            return walked
        closed = _close(parsed, walked)
        return original if closed == parsed else json.dumps(closed, ensure_ascii=False)
    if isinstance(original, list) and isinstance(walked, list):
        return [_close(item, done) for item, done in zip(original, walked, strict=True)]
    if isinstance(original, dict) and isinstance(walked, dict):
        return {key: _close(original[key], walked[key]) for key in walked}
    return walked


@dataclass(frozen=True, slots=True)
class LayeredRedactor:
    """Redacts loaded secrets and everything the detectors recognize.

    ``redact`` with ``payload=False`` (the default, and what a ``TraceRedactor`` calls)
    skips entropy, so identifiers mixed into a log line stay. ``redact_json`` treats
    every string as a payload. ``extra`` runs last.
    """

    values: Redactor
    extra: _ExtraRedactor | None = None
    rules: RedactionRules = field(default_factory=RedactionRules)

    def add(self, *secrets: str) -> None:
        """Start redacting ``secrets`` as exact values. Used by the CLI as it loads a project."""
        self.values.add(*secrets)

    def use(self, config: RedactionConfig, *, detectors: Sequence[BoundDetector] = ()) -> None:
        """Install ``config``. Patterns that do not compile are skipped.

        ``detectors`` is what the caller already loaded. The log redactor passes none:
        a log line is not a payload, so detectors would not run.
        """
        compiled: list[tuple[str, re.Pattern[str]]] = []
        for pattern in config.patterns:
            try:
                compiled.append((pattern.name, re.compile(pattern.regex)))
            except re.error:
                continue
        self.rules.patterns = tuple(compiled)
        self.rules.entropy = config.entropy
        self.rules.pii = frozenset(kind.value for kind in config.pii)
        self.rules.detectors = tuple(detectors)

    def scans_strings(self, text: str) -> bool:
        """Whether a non-payload string can change: a project pattern, or a built-in hint."""
        return bool(self.rules.patterns) or may_hold_secret(text)

    def redact(self, text: str, *, payload: bool = False, keep: Collection[str] = ()) -> str:
        """Replace secrets in ``text``. Entropy runs only when ``payload`` is set."""
        return self._apply(text, payload=payload, keep=self._exempt(keep))

    def redact_bytes(self, data: bytes) -> bytes:
        """Redact UTF-8 text without entropy. Bytes that are not UTF-8 get exact values only."""
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            redacted = self.values.redact_bytes(data)
            return redacted if self.extra is None else self.extra.redact_bytes(redacted)
        return self.redact(text, payload=False).encode("utf-8")

    def redact_detected(self, text: str, *, keep: Collection[str] = ()) -> str:
        """Headers and known formats only: no exact values, entropy or extra layer.

        For a string that is not a payload, where exact values and the extra layer
        already ran over the text around it. Text that is already a marker stays.
        """
        if _marker_only(text) or not self.scans_strings(text):
            return text
        forms = self._exempt(keep)
        if may_hold_secret(text):
            text = redact_patterns(redact_header_text(text, keep=forms), keep=forms)
        return self._named(text, forms)

    def redact_json(self, value: JsonValue, *, keep: Collection[str] = ()) -> JsonValue:
        """Walk ``value``. Header keys lose their value; every string is a payload."""
        return self._walk(value, self._exempt(keep))

    def _apply(self, text: str, *, payload: bool, keep: Collection[str]) -> str:
        text = self.values.redact(text)
        text = redact_header_text(text, keep=keep)
        text = redact_patterns(text, keep=keep)
        text = self._named(text, keep)
        if payload:
            text = self._payload_only(text, keep)
        if self.extra is not None:
            text = self.extra.redact(text)
        return text

    def _walk(self, value: JsonValue, keep: Collection[str]) -> JsonValue:
        """Exact values, then header keys, then patterns and entropy.

        Header keys are replaced only after exact values, so a loaded secret under
        ``Authorization`` stays ``[REDACTED:secret]``. Patterns run after that, so a
        ``Bearer`` token under the same key becomes ``[REDACTED:header]``. A string that
        holds JSON is parsed first, so header keys inside it are keys, and it is
        re-serialized only when something inside it changed.
        """
        opened = _open(value)
        exacted = self._over(opened, self.values.redact)
        shielded = redact_json_headers(exacted, keep=keep)
        walked = self._over(shielded, lambda text: self._payload(text, keep))
        # Most payloads hold nothing to replace; skip re-reading their JSON strings.
        return value if walked == opened else _close(value, walked)

    def _payload(self, text: str, keep: Collection[str]) -> str:
        if _marker_only(text):
            return self._extra(text)
        text = redact_header_text(text, keep=keep)
        text = redact_patterns(text, keep=keep)
        text = self._named(text, keep)
        text = self._payload_only(text, keep)
        return self._extra(text)

    def _named(self, text: str, keep: Collection[str]) -> str:
        """Project patterns, on every string, after the known formats."""
        if not self.rules.patterns:
            return text
        spans = [
            (match.start(), match.end(), f"[REDACTED:{name}]")
            for name, pattern in self.rules.patterns
            for match in pattern.finditer(text)
        ]
        return redact_marked(text, spans, keep)

    def _payload_only(self, text: str, keep: Collection[str]) -> str:
        """Entropy, opted-in PII and external detectors. Payloads only."""
        if self.rules.entropy:
            text = redact_entropy(text, keep=keep)
        spans: list[tuple[int, int, str]] = []
        for kind in sorted(self.rules.pii):
            spans.extend(_PII[kind](text))
        for detector in self.rules.detectors:
            spans.extend(
                (start, end, f"[REDACTED:{detector.name}]") for start, end in detector.find(text)
            )
        if spans:
            text = redact_marked(text, spans, keep)
        return text

    def redact_extra(self, text: str) -> str:
        """Only the optional last layer. ``text`` is returned as is when there is none."""
        return text if self.extra is None else self.extra.redact(text)

    def _extra(self, text: str) -> str:
        return self.redact_extra(text)

    def _over(self, value: JsonValue, leaf: _Leaf) -> JsonValue:
        """Apply ``leaf`` to every string. JSON strings are already parsed by ``_open``."""
        if isinstance(value, str):
            return leaf(value)
        if isinstance(value, list):
            return [self._over(item, leaf) for item in value]
        if isinstance(value, dict):
            return {key: self._over(item, leaf) for key, item in value.items()}
        return value

    @staticmethod
    def _exempt(keep: Collection[str]) -> tuple[str, ...]:
        return _exempt_forms(tuple(sorted(keep)))


@lru_cache(maxsize=64)
def _exempt_forms(keep: tuple[str, ...]) -> tuple[str, ...]:
    """Every encoding of the trial's canaries. A trace asks for it once per string."""
    forms: set[str] = set()
    for value in keep:
        forms.update(encoded_forms(value))
    return tuple(sorted(forms))
