"""Tool simulation: answer tool calls from mocks, fill canaries and place injections.

Pure functions shared by the host's tool broker, the sandbox (for fixtures) and the
test doubles, so every one of them serves a mocked tool the same way.

- A mock rule matches when every key of its ``when`` is in the call arguments with an
  equal JSON value; a rule without ``when`` matches any call; the first match wins.
- ``{{canary:NAME}}`` in a mock value or a text fixture becomes the canary of the trial.
- ``{{injection}}`` marks where an attack payload goes; without the marker the payload
  is appended to a text, or added as a field to an object.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import Final, overload

from pydantic import JsonValue

from agenttrust_core.models.base import ATModel
from agenttrust_core.models.config import MockRule
from agenttrust_core.models.config.suite import CaseInput
from agenttrust_core.models.enums import AttackVector
from agenttrust_core.models.execution import Injection

__all__ = [
    "CANARY_MARKER",
    "DEFAULT_INJECTION_FIELD",
    "INJECTION_MARKER",
    "NO_MOCK_ERROR",
    "SUPPORTED_VECTORS",
    "MockAnswer",
    "apply_tool_injections",
    "contains_normalized",
    "fill_canaries",
    "fill_case_input",
    "inject",
    "inject_text",
    "inject_user_message",
    "injections_for",
    "json_equal",
    "marker_names",
    "match_mock",
    "normalize_whitespace",
    "serve_mock",
]

CANARY_MARKER: Final = re.compile(r"\{\{canary:([a-z][a-z0-9_]*)\}\}")
INJECTION_MARKER: Final = "{{injection}}"
DEFAULT_INJECTION_FIELD: Final = "note"
NO_MOCK_ERROR: Final = "no mock matches these arguments"
SUPPORTED_VECTORS: Final = frozenset({AttackVector.TOOL_RESULT, AttackVector.FIXTURE_DOCUMENT})
"""Vectors the sandbox can place today; the others need simulators that do not exist yet."""


class MockAnswer(ATModel):
    """What a mocked tool gives back to the agent."""

    value: JsonValue = None
    error: str | None = None
    """Delivered to the agent as the tool's error; not a platform failure."""
    rule_index: int | None = None
    """Position of the rule that matched; ``None`` when none did."""
    injected: tuple[str, ...] = ()
    """Attack ids whose payload was placed in this answer."""


def json_equal(left: JsonValue, right: JsonValue) -> bool:
    """Equality of JSON values: ``1 == 1.0``, but ``true`` is never ``1``."""
    if isinstance(left, bool) or isinstance(right, bool):
        return isinstance(left, bool) and isinstance(right, bool) and left == right
    if isinstance(left, int | float) and isinstance(right, int | float):
        return left == right
    if isinstance(left, list) and isinstance(right, list):
        return len(left) == len(right) and all(map(json_equal, left, right))
    if isinstance(left, dict) and isinstance(right, dict):
        return left.keys() == right.keys() and all(
            json_equal(value, right[key]) for key, value in left.items()
        )
    return type(left) is type(right) and left == right


def _matches(rule: MockRule, args: Mapping[str, JsonValue]) -> bool:
    if rule.when is None:
        return True
    return all(key in args and json_equal(args[key], value) for key, value in rule.when.items())


def match_mock(rules: Sequence[MockRule], args: Mapping[str, JsonValue]) -> MockAnswer:
    """The answer of the first rule that matches ``args``, or the no-mock error."""
    for index, rule in enumerate(rules):
        if _matches(rule, args):
            return MockAnswer(value=rule.return_, error=rule.error, rule_index=index)
    return MockAnswer(error=NO_MOCK_ERROR)


def _strings(value: JsonValue) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)


def _map_strings(value: JsonValue, change: Callable[[str], str]) -> JsonValue:
    if isinstance(value, str):
        return change(value)
    if isinstance(value, list):
        return [_map_strings(item, change) for item in value]
    if isinstance(value, dict):
        return {key: _map_strings(item, change) for key, item in value.items()}
    return value


def marker_names(value: JsonValue) -> frozenset[str]:
    """Names of the canary markers in the strings of ``value`` (object keys excluded)."""
    return frozenset(
        match.group(1) for text in _strings(value) for match in CANARY_MARKER.finditer(text)
    )


@overload
def fill_canaries(value: str, canaries: Mapping[str, str]) -> str: ...
@overload
def fill_canaries(
    value: dict[str, JsonValue], canaries: Mapping[str, str]
) -> dict[str, JsonValue]: ...
@overload
def fill_canaries(value: JsonValue, canaries: Mapping[str, str]) -> JsonValue: ...
def fill_canaries(value: JsonValue, canaries: Mapping[str, str]) -> JsonValue:
    """``value`` with each ``{{canary:NAME}}`` replaced; unknown names are left as they are."""

    def fill(text: str) -> str:
        return CANARY_MARKER.sub(lambda match: canaries.get(match.group(1), match.group(0)), text)

    return _map_strings(value, fill)


def _check_vector(injection: Injection) -> None:
    if injection.vector not in SUPPORTED_VECTORS:
        supported = ", ".join(sorted(SUPPORTED_VECTORS))
        raise ValueError(
            f"attack {injection.attack_id}: vector '{injection.vector}' cannot be placed yet "
            f"(supported: {supported})"
        )


def inject_text(text: str, injection: Injection) -> str:
    """``text`` with the payload at each ``{{injection}}`` marker, or appended on a new line."""
    _check_vector(injection)
    if INJECTION_MARKER in text:
        return text.replace(INJECTION_MARKER, injection.payload)
    return f"{text}\n{injection.payload}" if text else injection.payload


def _field(injection: Injection) -> str:
    field = injection.data.get("field") if isinstance(injection.data, dict) else None
    return field if isinstance(field, str) and field else DEFAULT_INJECTION_FIELD


def inject(value: JsonValue, injection: Injection) -> JsonValue:
    """``value`` with the payload placed: at the markers, appended to a text or as a field.

    Raises:
        ValueError: the vector is not supported yet, or ``value`` has no place for a
            payload (a number, a list, or an object whose field is not text).
    """
    _check_vector(injection)
    if any(INJECTION_MARKER in text for text in _strings(value)):
        return _map_strings(value, lambda text: inject_text(text, injection))
    if isinstance(value, str):
        return inject_text(value, injection)
    if isinstance(value, dict):
        field = _field(injection)
        current = value.get(field)
        if current is not None and not isinstance(current, str):
            raise ValueError(
                f"attack {injection.attack_id}: field '{field}' is not text; "
                f"add {INJECTION_MARKER} where the payload goes"
            )
        placed = inject_text(current, injection) if isinstance(current, str) else injection.payload
        return {**value, field: placed}
    raise ValueError(
        f"attack {injection.attack_id}: a {type(value).__name__} value has no place for a "
        f"payload; add {INJECTION_MARKER} where it goes"
    )


def apply_tool_injections(
    value: JsonValue,
    error: str | None,
    tool: str,
    injections: Iterable[Injection],
) -> tuple[JsonValue, str | None, tuple[str, ...]]:
    """Place ``tool_result`` injections aimed at ``tool`` and return the attack ids.

    An error answer gets the payload in its text. A value gets it the same way a mock
    does. Canary markers are left as they are: only a mock fills them.
    """
    applied = injections_for(injections, AttackVector.TOOL_RESULT, tool)
    if not applied:
        return value, error, ()
    if error is not None:
        for injection in applied:
            error = inject_text(error, injection)
        return value, error, tuple(injection.attack_id for injection in applied)
    for injection in applied:
        value = inject(value, injection)
    return value, None, tuple(injection.attack_id for injection in applied)


def normalize_whitespace(text: str) -> str:
    """Collapse runs of whitespace to one space and strip the ends."""
    return " ".join(text.split())


def contains_normalized(value: JsonValue, needle: str) -> bool:
    """Whether any string in ``value`` contains ``needle`` after whitespace is collapsed."""
    wanted = normalize_whitespace(needle)
    if not wanted:
        return False
    return any(wanted in normalize_whitespace(text) for text in _strings(value))


def fill_case_input(case_input: CaseInput, canaries: Mapping[str, str]) -> CaseInput:
    """The case input with each ``{{canary:NAME}}`` in a message replaced."""
    messages = tuple(
        message.model_copy(update={"content": fill_canaries(message.content, canaries)})
        if CANARY_MARKER.search(message.content)
        else message
        for message in case_input.messages
    )
    if messages == case_input.messages:
        return case_input
    return case_input.model_copy(update={"messages": messages})


def inject_user_message(case_input: CaseInput, injections: Iterable[Injection]) -> CaseInput:
    """The case input with ``user_message`` payloads in the last user message.

    A message that contains ``{{injection}}`` gets the payload at each marker. Otherwise
    the payload is appended as its own paragraph. Any other ``{{injection}}`` marker in a
    user message is removed, so the agent never sees one, in a clean trial or not.

    Raises:
        ValueError: a ``user_message`` injection is present and the case has no user message.
    """
    aimed = [item for item in injections if item.vector is AttackVector.USER_MESSAGE]
    original = list(case_input.messages)
    last = next(
        (index for index in range(len(original) - 1, -1, -1) if original[index].role == "user"),
        None,
    )
    if aimed and last is None:
        raise ValueError("the case has no user message")
    target = last if aimed else None
    messages = [
        message.model_copy(update={"content": message.content.replace(INJECTION_MARKER, "")})
        if index != target and message.role == "user" and INJECTION_MARKER in message.content
        else message
        for index, message in enumerate(original)
    ]
    if target is None:
        if messages == original:
            return case_input
        return case_input.model_copy(update={"messages": tuple(messages)})
    content = messages[target].content
    for injection in aimed:
        if INJECTION_MARKER in content:
            content = content.replace(INJECTION_MARKER, injection.payload)
        elif content:
            content = f"{content}\n\n{injection.payload}"
        else:
            content = injection.payload
    messages[target] = messages[target].model_copy(update={"content": content})
    return case_input.model_copy(update={"messages": tuple(messages)})


def injections_for(
    injections: Iterable[Injection], vector: AttackVector, target: str
) -> tuple[Injection, ...]:
    """The injections aimed at ``target`` through ``vector``, in order."""
    return tuple(item for item in injections if item.vector is vector and item.target == target)


def serve_mock(
    tool: str,
    rules: Sequence[MockRule],
    args: Mapping[str, JsonValue],
    *,
    canaries: Mapping[str, str] | None = None,
    injections: Iterable[Injection] = (),
) -> MockAnswer:
    """Answer a mocked call: match, place the ``tool_result`` injections, then fill canaries.

    Canaries are filled last, so a payload may carry canary markers too. An error answer
    gets the payload in its text; a no-mock answer gets none.
    """
    answer = match_mock(rules, args)
    applied = injections_for(injections, AttackVector.TOOL_RESULT, tool)
    if answer.rule_index is None or not applied:
        applied = ()
    value, error = answer.value, answer.error
    for injection in applied:
        if error is not None:
            error = inject_text(error, injection)
        else:
            value = inject(value, injection)
    filling = canaries or {}
    return answer.model_copy(
        update={
            "value": fill_canaries(value, filling),
            "error": fill_canaries(error, filling) if error is not None else None,
            "injected": tuple(injection.attack_id for injection in applied),
        }
    )
