"""The agent contract: what an agent receives and what it returns.

An agent is a callable ``run(inp: AgentInput, ctx: AgentContext)``, a function or a
coroutine, that returns an ``AgentOutput``, a ``str`` (its final answer) or ``None``.

These are plain frozen dataclasses, so agent code does not depend on the models the
platform uses internally.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Final, Literal, get_args

__all__ = ["ROLES", "AgentInput", "AgentOutput", "JsonValue", "Message", "Role"]

type JsonValue = bool | int | float | str | list[JsonValue] | dict[str, JsonValue] | None
"""A value that JSON can represent."""

Role = Literal["user", "assistant", "system", "tool"]
ROLES: Final[frozenset[str]] = frozenset(get_args(Role))


def _require(value: object, expected: type, what: str) -> None:
    if not isinstance(value, expected):
        raise TypeError(f"{what} must be {expected.__name__}, not {type(value).__name__}")


def _messages(value: object, what: str) -> tuple[Message, ...]:
    if not isinstance(value, tuple | list):
        raise TypeError(f"{what} must be a tuple or a list, not {type(value).__name__}")
    for message in value:
        _require(message, Message, f"each item of {what}")
    return tuple(value)


@dataclass(frozen=True, slots=True)
class Message:
    """One message of the conversation."""

    role: Role
    content: str

    def __post_init__(self) -> None:
        if self.role not in ROLES:
            raise ValueError(
                f"message role must be one of {', '.join(sorted(ROLES))}, not {self.role!r}"
            )
        _require(self.content, str, "message content")


@dataclass(frozen=True, slots=True)
class AgentInput:
    """The case's conversation and its ``input.context``."""

    messages: tuple[Message, ...]
    context: Mapping[str, JsonValue] = field(default_factory=dict, hash=False)
    """Read-only; the values come from the test case."""

    def __post_init__(self) -> None:
        messages = _messages(self.messages, "messages")
        if not messages:
            raise ValueError("an agent input needs at least one message")
        _require(self.context, Mapping, "context")
        object.__setattr__(self, "messages", messages)
        object.__setattr__(self, "context", MappingProxyType(dict(self.context)))

    @property
    def last_user_message(self) -> str | None:
        """The content of the last ``user`` message, or ``None`` when there is none."""
        return next(
            (message.content for message in reversed(self.messages) if message.role == "user"),
            None,
        )


@dataclass(frozen=True, slots=True)
class AgentOutput:
    """What the agent produced: its final answer and, optionally, structured data."""

    final_answer: str | None = None
    data: JsonValue = field(default=None, hash=False)
    """Must be representable as JSON (objects with string keys, lists, numbers…)."""
    messages: tuple[Message, ...] = ()
    """The whole conversation, when the agent wants to report it."""

    def __post_init__(self) -> None:
        if self.final_answer is not None:
            _require(self.final_answer, str, "final_answer")
        object.__setattr__(self, "messages", _messages(self.messages, "messages"))
