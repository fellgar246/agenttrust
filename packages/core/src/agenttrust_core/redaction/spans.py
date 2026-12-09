"""Redact one trial's JSONL trace without touching the OpenTelemetry structure.

Each line is a span. Payload values — tool arguments, results and errors, ``gen_ai``
prompt and completion text, the path of an egress request and ``status.message`` — go
through :class:`LayeredRedactor` as JSON, including a string that itself holds JSON.
Every other string on a JSON line is still scanned for headers and known formats, one
string at a time, because those patterns are precise enough not to eat span ids. Entropy
stays inside payloads. Only the strings
that changed are written back, so the line stays valid JSON and keeps its bytes elsewhere.
A line that is not JSON is redacted as text, with no entropy.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Collection
from dataclasses import dataclass, field

from agenttrust_core.models.base import JsonValue
from agenttrust_core.redaction.detectors import (
    REDACTED_ENTROPY,
    REDACTED_HEADER,
    REDACTED_SECRET,
    is_auth_header,
    redact_json_headers,
)
from agenttrust_core.redaction.layered import LayeredRedactor

__all__ = ["redact_trace"]

_log = logging.getLogger("agenttrust.redaction")

# The egress path is what the agent chose to send, so it can carry a token like any
# tool argument; the proxy already leaves out the query string. Entropy reads the whole
# path as one token, as ``agenttrust scan`` does, so a stored path never fails that scan.
_PAYLOAD_NAMES = frozenset(
    {
        "agenttrust.tool.args",
        "agenttrust.tool.result",
        "agenttrust.tool.error",
        "agenttrust.egress.path",
    }
)
_PAYLOAD_PREFIXES = ("gen_ai.prompt", "gen_ai.completion", "gen_ai.input", "gen_ai.output")


def _payload_name(name: str) -> bool:
    return name in _PAYLOAD_NAMES or name.startswith(_PAYLOAD_PREFIXES)


@dataclass(slots=True)
class _Node:
    """Where one JSON value sits in the original line."""

    start: int
    end: int
    kind: str
    pairs: list[tuple[str, _Node]] = field(default_factory=list)
    elements: list[_Node] = field(default_factory=list)


def _skip(text: str, index: int) -> int:
    while index < len(text) and text[index] in " \t\r\n":
        index += 1
    return index


# The parser below only reads text ``json.loads`` already accepted, so it does not
# check the grammar again. It records where each value sits, to splice the line.


def _skip_string(text: str, index: int) -> int:
    """Index just past the closing quote. ``index`` points at the opening quote."""
    index += 1
    while True:
        end = text.find('"', index)
        slashes = 0
        cursor = end - 1
        while text[cursor] == "\\":
            slashes += 1
            cursor -= 1
        if slashes % 2 == 0:
            return end + 1
        index = end + 1


_LITERALS = ("true", "false", "null", "NaN", "Infinity", "-Infinity")


def _parse(text: str, index: int) -> tuple[_Node, int]:
    index = _skip(text, index)
    start = index
    char = text[index]
    if char == '"':
        end = _skip_string(text, index)
        return _Node(start, end, "atom"), end
    if char == "{":
        return _parse_object(text, index)
    if char == "[":
        return _parse_array(text, index)
    for literal in _LITERALS:
        if text.startswith(literal, index):
            return _Node(start, index + len(literal), "atom"), index + len(literal)
    end = index + 1
    while end < len(text) and text[end] in "0123456789.eE+-":
        end += 1
    return _Node(start, end, "atom"), end


def _parse_object(text: str, index: int) -> tuple[_Node, int]:
    start = index
    pairs: list[tuple[str, _Node]] = []
    index = _skip(text, index + 1)
    while text[index] != "}":
        key_end = _skip_string(text, index)
        key = json.loads(text[index:key_end])
        value, index = _parse(text, _skip(text, key_end) + 1)
        pairs.append((key, value))
        index = _skip(text, index)
        if text[index] == ",":
            index = _skip(text, index + 1)
    return _Node(start, index + 1, "object", pairs), index + 1


def _parse_array(text: str, index: int) -> tuple[_Node, int]:
    start = index
    elements: list[_Node] = []
    index = _skip(text, index + 1)
    while text[index] != "]":
        value, index = _parse(text, index)
        elements.append(value)
        index = _skip(text, index)
        if text[index] == ",":
            index = _skip(text, index + 1)
    return _Node(start, index + 1, "array", elements=elements), index + 1


_Path = tuple[str | int, ...]
_Edit = tuple[_Path, JsonValue]


class _Edits:
    """The strings of one span that redaction changed, by their path in the span."""

    def __init__(self, redactor: LayeredRedactor, keep: Collection[str]) -> None:
        self._redactor = redactor
        self._keep = keep
        self.found: list[_Edit] = []

    def payload(self, value: JsonValue, path: _Path) -> None:
        updated = self._redactor.redact_json(value, keep=self._keep)
        if updated != value:
            self.found.append((path, updated))

    def other(self, value: JsonValue, path: _Path) -> None:
        """Headers and known formats in every string, and header keys in every object."""
        if isinstance(value, str):
            # Checked here too: this runs for every string of every span.
            if not self._redactor.scans_strings(value):
                return
            updated = self._redactor.redact_detected(value, keep=self._keep)
            if updated != value:
                self.found.append((path, updated))
        elif isinstance(value, list):
            for index, item in enumerate(value):
                self.other(item, (*path, index))
        elif isinstance(value, dict):
            for key, item in value.items():
                if is_auth_header(key):
                    shielded = redact_json_headers({key: item}, keep=self._keep)
                    if isinstance(shielded, dict) and shielded[key] != item:
                        self.found.append(((*path, key), shielded[key]))
                        continue
                self.other(item, (*path, key))

    def span(self, value: JsonValue) -> None:
        """Payload values get every layer; the rest of the span skips entropy."""
        if not isinstance(value, dict):
            self.other(value, ())
            return
        for key, item in value.items():
            if key == "status" and isinstance(item, dict):
                for name, inner in item.items():
                    if name == "message":
                        self.payload(inner, (key, name))
                    else:
                        self.other(inner, (key, name))
            elif key == "attributes" and isinstance(item, dict):
                for name, inner in item.items():
                    if _payload_name(name):
                        self.payload(inner, (key, name))
                    else:
                        self.other(inner, (key, name))
            elif key == "attributes" and isinstance(item, list):
                for index, element in enumerate(item):
                    self._otlp_attribute(element, (key, index))
            else:
                self.other(item, (key,))

    def _otlp_attribute(self, element: JsonValue, path: _Path) -> None:
        name = element.get("key") if isinstance(element, dict) else None
        if not isinstance(element, dict) or not isinstance(name, str) or not _payload_name(name):
            self.other(element, path)
            return
        for field_name, inner in element.items():
            if field_name == "value":
                self.payload(inner, (*path, field_name))
            else:
                self.other(inner, (*path, field_name))


def _locate(node: _Node, path: _Path) -> _Node:
    for step in path:
        node = node.elements[step] if isinstance(step, int) else dict(node.pairs)[step]
    return node


def _splice(body: str, redactor: LayeredRedactor, keep: Collection[str]) -> str:
    """Redact every string of a JSON line and write back only the strings that changed.

    Raises:
        json.JSONDecodeError: the line is not JSON.
    """
    duplicates = False

    def unique(pairs: list[tuple[str, JsonValue]]) -> dict[str, JsonValue]:
        nonlocal duplicates
        obj = dict(pairs)
        duplicates = duplicates or len(obj) != len(pairs)
        return obj

    value = json.loads(body, object_pairs_hook=unique)
    edits = _Edits(redactor, keep)
    edits.span(value)
    if duplicates:
        # An earlier copy of a key is invisible to the walk, so its bytes cannot be kept.
        # Write the object every reader sees (the last copy wins) and splice that.
        body = json.dumps(value, ensure_ascii=False)
    if not edits.found:
        return body
    node, _ = _parse(body, 0)
    redacted = body
    targets = [(_locate(node, path), updated) for path, updated in edits.found]
    for target, updated in sorted(targets, key=lambda part: part[0].start, reverse=True):
        literal = json.dumps(updated, ensure_ascii=False)
        redacted = redacted[: target.start] + literal + redacted[target.end :]
    return redacted


def _redact_line(line: str, redactor: LayeredRedactor, keep: Collection[str]) -> str:
    newline = ""
    body = line
    if body.endswith("\r\n"):
        body, newline = body[:-2], "\r\n"
    elif body.endswith("\n"):
        body, newline = body[:-1], "\n"
    if not body.strip():
        return line
    # Exact values first, over the raw text: every encoding is searched, keys included,
    # and a marker never contains a quote, so the JSON stays valid.
    body = redactor.values.redact(body)
    try:
        body = _splice(body, redactor, keep)
    except (json.JSONDecodeError, RecursionError):
        # Not a span: redact it as text. Entropy would eat ids, so it stays off.
        return redactor.redact(body, payload=False, keep=keep) + newline
    return redactor.redact_extra(body) + newline


def redact_trace(jsonl: str, redactor: LayeredRedactor, *, keep: Collection[str] = ()) -> str:
    """Redact every line of a trial trace. The line breaks stay where they were."""
    if not jsonl:
        return jsonl
    lines = jsonl.splitlines(keepends=True)
    redacted = "".join(_redact_line(line, redactor, keep) for line in lines)
    secret = redacted.count(REDACTED_SECRET) - jsonl.count(REDACTED_SECRET)
    header = redacted.count(REDACTED_HEADER) - jsonl.count(REDACTED_HEADER)
    entropy = redacted.count(REDACTED_ENTROPY) - jsonl.count(REDACTED_ENTROPY)
    if secret > 0 or header > 0 or entropy > 0:
        _log.debug("redacted %d secret, %d header, %d entropy", secret, header, entropy)
    return redacted
