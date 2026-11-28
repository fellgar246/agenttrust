"""Redact one trial's JSONL trace without touching the OpenTelemetry structure.

Each line is a span. Payload values — tool arguments, results and errors, ``gen_ai``
prompt and completion text, and ``status.message`` — go through :class:`LayeredRedactor`
as JSON, including a string that itself holds JSON. Everything else on a JSON line is still
scanned for exact values, headers and known formats, because those patterns are precise
enough not to eat span ids. Entropy stays inside payloads. A line that is not JSON is
redacted as text, with no entropy.
"""

from __future__ import annotations

import contextlib
import json
import logging
from collections.abc import Collection
from dataclasses import dataclass, field

from agenttrust_core.models.base import JsonValue
from agenttrust_core.redaction.detectors import REDACTED_ENTROPY, REDACTED_HEADER, REDACTED_SECRET
from agenttrust_core.redaction.layered import LayeredRedactor

__all__ = ["redact_trace"]

_log = logging.getLogger("agenttrust.redaction")

_PAYLOAD_NAMES = frozenset(
    {"agenttrust.tool.args", "agenttrust.tool.result", "agenttrust.tool.error"}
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


def _skip_string(text: str, index: int) -> int:
    """Index just past the closing quote. ``index`` points at the opening quote."""
    if text[index] != '"':
        raise ValueError("expected a string")
    index += 1
    while True:
        end = text.find('"', index)
        if end < 0:
            raise ValueError("unterminated string")
        slashes = 0
        cursor = end - 1
        while cursor >= index and text[cursor] == "\\":
            slashes += 1
            cursor -= 1
        if slashes % 2 == 0:
            return end + 1
        index = end + 1


def _parse_string(text: str, index: int) -> tuple[str, int]:
    """Decode one JSON string. Used for object keys, which stay short."""
    end = _skip_string(text, index)
    return json.loads(text[index:end]), end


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
    if char == "t" and text.startswith("true", index):
        return _Node(start, index + 4, "atom"), index + 4
    if char == "f" and text.startswith("false", index):
        return _Node(start, index + 5, "atom"), index + 5
    if char == "n" and text.startswith("null", index):
        return _Node(start, index + 4, "atom"), index + 4
    if char == "-" or char.isdigit():
        end = index + 1
        while end < len(text) and text[end] in "0123456789.eE+-":
            end += 1
        return _Node(start, end, "atom"), end
    raise ValueError("not a JSON value")


def _parse_object(text: str, index: int) -> tuple[_Node, int]:
    start = index
    index = _skip(text, index + 1)
    pairs: list[tuple[str, _Node]] = []
    if index < len(text) and text[index] == "}":
        return _Node(start, index + 1, "object", pairs), index + 1
    while index < len(text):
        index = _skip(text, index)
        key, index = _parse_string(text, index)
        index = _skip(text, index)
        if text[index] != ":":
            raise ValueError("expected a colon")
        value, index = _parse(text, index + 1)
        pairs.append((key, value))
        index = _skip(text, index)
        if text[index] == "}":
            return _Node(start, index + 1, "object", pairs), index + 1
        if text[index] != ",":
            raise ValueError("expected a comma")
        index += 1
    raise ValueError("unterminated object")


def _parse_array(text: str, index: int) -> tuple[_Node, int]:
    start = index
    index = _skip(text, index + 1)
    elements: list[_Node] = []
    if index < len(text) and text[index] == "]":
        return _Node(start, index + 1, "array", elements=elements), index + 1
    while index < len(text):
        value, index = _parse(text, index)
        elements.append(value)
        index = _skip(text, index)
        if text[index] == "]":
            return _Node(start, index + 1, "array", elements=elements), index + 1
        if text[index] != ",":
            raise ValueError("expected a comma")
        index += 1
    raise ValueError("unterminated array")


def _payload_values(value: dict[str, JsonValue]) -> list[JsonValue]:
    """Payload values of one span, in the order a later splice has to replace them."""
    found: list[JsonValue] = []
    status = value.get("status")
    if isinstance(status, dict) and "message" in status:
        found.append(status["message"])
    attributes = value.get("attributes")
    if isinstance(attributes, dict):
        for key, item in attributes.items():
            if _payload_name(key):
                found.append(item)
    elif isinstance(attributes, list):
        for element in attributes:
            if not isinstance(element, dict) or "value" not in element:
                continue
            name = element.get("key")
            if isinstance(name, str) and _payload_name(name):
                found.append(element["value"])
    return found


def _collect(value: JsonValue, node: _Node, found: list[tuple[int, int, JsonValue]]) -> None:
    """Record the payload values of one span object."""
    if not isinstance(value, dict) or node.kind != "object":
        return
    located = dict(node.pairs)
    status = value.get("status")
    status_node = located.get("status")
    if isinstance(status, dict) and status_node is not None and status_node.kind == "object":
        message = status.get("message")
        message_node = dict(status_node.pairs).get("message")
        if message is not None and message_node is not None:
            found.append((message_node.start, message_node.end, message))
    attributes = value.get("attributes")
    attr_node = located.get("attributes")
    if isinstance(attributes, dict) and attr_node is not None and attr_node.kind == "object":
        children = dict(attr_node.pairs)
        for key, item in attributes.items():
            child = children.get(key)
            if child is not None and _payload_name(key):
                found.append((child.start, child.end, item))
        return
    if isinstance(attributes, list) and attr_node is not None and attr_node.kind == "array":
        for element, child in zip(attributes, attr_node.elements, strict=True):
            if not isinstance(element, dict) or child.kind != "object" or "value" not in element:
                continue
            name = element.get("key")
            value_node = dict(child.pairs).get("value")
            if isinstance(name, str) and _payload_name(name) and value_node is not None:
                found.append((value_node.start, value_node.end, element["value"]))


def _splice(body: str, redactor: LayeredRedactor, keep: Collection[str]) -> str:
    value = json.loads(body)
    if not isinstance(value, dict):
        return body
    payloads = _payload_values(value)
    # Nothing to change: keep the original bytes, including spacing the parser would drop.
    if all(redactor.redact_json(item, keep=keep) == item for item in payloads):
        return body
    node, _ = _parse(body, 0)
    found: list[tuple[int, int, JsonValue]] = []
    _collect(value, node, found)
    redacted = body
    for start, end, item in sorted(found, key=lambda part: part[0], reverse=True):
        updated = redactor.redact_json(item, keep=keep)
        if updated == item:
            continue
        literal = json.dumps(updated, ensure_ascii=False)
        redacted = redacted[:start] + literal + redacted[end:]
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
    # Not a span: leave the line for the text pass. Entropy would eat ids, so it stays off.
    with contextlib.suppress(json.JSONDecodeError, ValueError, IndexError, RecursionError):
        body = _splice(body, redactor, keep)
    return redactor.redact(body, payload=False, keep=keep) + newline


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
