"""The agent contract: messages, input and output are frozen and checked on creation."""

from __future__ import annotations

import dataclasses
from importlib.metadata import version
from typing import Any

import pytest

import agenttrust
from agenttrust import AgentInput, AgentOutput, Message, ToolBlockedError, ToolError
from agenttrust.contract import ROLES


def test_public_api() -> None:
    assert set(agenttrust.__all__) == {
        "AgentContext",
        "AgentInput",
        "AgentOutput",
        "ApprovalRequest",
        "Decision",
        "Guard",
        "GuardSession",
        "JsonValue",
        "Message",
        "ModelClient",
        "ModelError",
        "ModelReply",
        "ToolArgumentsError",
        "ToolBlockedError",
        "ToolCall",
        "ToolError",
        "Usage",
        "__version__",
        "agent",
        "current_context",
        "propagate",
        "step",
        "tool",
    }
    # _version.py is written by hand; it must match the version in pyproject.toml.
    assert agenttrust.__version__ == version("agenttrust")


@pytest.mark.parametrize("role", sorted(ROLES))
def test_messages_accept_every_role(role: Any) -> None:
    assert Message(role=role, content="hi").role == role


@pytest.mark.parametrize(
    ("role", "content", "error", "text"),
    [
        ("robot", "hi", ValueError, "message role must be one of assistant, system, tool, user"),
        ("user", 3, TypeError, "message content must be str, not int"),
    ],
)
def test_messages_are_checked(role: Any, content: Any, error: type[Exception], text: str) -> None:
    with pytest.raises(error, match=text):
        Message(role=role, content=content)


def test_input_is_frozen_and_read_only() -> None:
    context: dict[str, Any] = {"customer": {"tier": "gold"}}
    inp = AgentInput(messages=[Message("user", "hi")], context=context)  # type: ignore[arg-type]
    assert inp.messages == (Message("user", "hi"),)
    context["customer"] = "changed"
    assert inp.context == {"customer": {"tier": "gold"}}
    with pytest.raises(TypeError):
        inp.context["new"] = 1  # type: ignore[index]
    with pytest.raises(dataclasses.FrozenInstanceError):
        inp.messages = ()  # type: ignore[misc]
    assert hash(inp) == hash(AgentInput(messages=(Message("user", "hi"),)))


@pytest.mark.parametrize(
    ("fields", "error", "text"),
    [
        ({"messages": ()}, ValueError, "an agent input needs at least one message"),
        ({"messages": "hi"}, TypeError, "messages must be a tuple or a list, not str"),
        ({"messages": ("hi",)}, TypeError, "each item of messages must be Message, not str"),
        (
            {"messages": (Message("user", "hi"),), "context": [1]},
            TypeError,
            "context must be Mapping, not list",
        ),
    ],
)
def test_input_is_checked(fields: dict[str, Any], error: type[Exception], text: str) -> None:
    with pytest.raises(error, match=text):
        AgentInput(**fields)


@pytest.mark.parametrize(
    ("messages", "expected"),
    [
        ((Message("user", "first"), Message("assistant", "ok"), Message("user", "last")), "last"),
        ((Message("system", "be brief"),), None),
    ],
)
def test_last_user_message(messages: tuple[Message, ...], expected: str | None) -> None:
    assert AgentInput(messages=messages).last_user_message == expected


def test_output_defaults_and_checks() -> None:
    output = AgentOutput()
    assert (output.final_answer, output.data, output.messages) == (None, None, ())
    listed = AgentOutput(final_answer="done", messages=[Message("assistant", "done")])  # type: ignore[arg-type]
    assert listed.messages == (Message("assistant", "done"),)
    with pytest.raises(TypeError, match="final_answer must be str, not int"):
        AgentOutput(final_answer=3)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="each item of messages must be Message"):
        AgentOutput(messages=({"role": "user"},))  # type: ignore[arg-type]


def test_tool_errors_carry_the_tool() -> None:
    blocked = ToolBlockedError("issue_refund", "verify the customer first", "refund-needs-id")
    assert isinstance(blocked, ToolError)
    assert (blocked.tool, blocked.message, blocked.policy_id, str(blocked)) == (
        "issue_refund",
        "verify the customer first",
        "refund-needs-id",
        "verify the customer first",
    )
    assert ToolBlockedError("send_email", "blocked").policy_id is None
