"""The model call contract: messages, request keys and responses."""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from agenttrust_core.llm import (
    ChatMessage,
    ModelRequest,
    ModelResponse,
    ModelTool,
    ToolCallRequest,
    request_key,
)
from agenttrust_core.models.config import ModelParams


def _request(**changes: Any) -> ModelRequest:
    data: dict[str, Any] = {
        "messages": [
            {"role": "system", "content": "You help customers."},
            {"role": "user", "content": "Where is order 1002?"},
        ],
        "tools": [{"name": "lookup_order", "description": "Find an order."}],
        "params": {"temperature": 0.2, "seed": 7},
    }
    data.update(changes)
    return ModelRequest.model_validate(data)


def test_a_tool_round_trip_is_a_valid_conversation() -> None:
    call = ToolCallRequest(id="call_1", name="lookup_order", arguments={"order_id": "1002"})
    asked = ChatMessage(role="assistant", tool_calls=(call,))
    answered = ChatMessage(role="tool", tool_call_id="call_1", content='{"status": "shipped"}')
    request = ModelRequest(messages=(ChatMessage(role="user", content="hi"), asked, answered))
    assert ModelRequest.model_validate_json(request.model_dump_json()) == request


@pytest.mark.parametrize(
    ("message", "reason"),
    [
        ({"role": "user", "tool_calls": [{"id": "c", "name": "t"}], "content": "x"}, "only an"),
        ({"role": "tool", "content": "x"}, "tool_call_id"),
        ({"role": "user", "content": "x", "tool_call_id": "c"}, "tool_call_id"),
        ({"role": "assistant"}, "content or tool_calls"),
        ({"role": "user"}, "needs content"),
    ],
)
def test_a_message_has_the_fields_of_its_role(message: dict[str, Any], reason: str) -> None:
    with pytest.raises(ValidationError, match=reason):
        ChatMessage.model_validate(message)


def test_a_request_needs_a_message() -> None:
    with pytest.raises(ValidationError):
        ModelRequest(messages=())


def test_the_key_is_stable_and_follows_every_field() -> None:
    base = _request()
    key = request_key("openai", "gpt-5-mini", base)
    assert key.startswith("sha256:")
    reordered = ModelRequest.model_validate(
        {
            "params": {"seed": 7, "temperature": 0.2},
            "tools": [{"description": "Find an order.", "name": "lookup_order"}],
            "messages": [
                {"content": "You help customers.", "role": "system"},
                {"content": "Where is order 1002?", "role": "user"},
            ],
        }
    )
    assert request_key("openai", "gpt-5-mini", reordered) == key
    variants = [
        request_key("openai", "gpt-5", base),
        request_key("other", "gpt-5-mini", base),
        request_key("openai", "gpt-5-mini", _request(params={"temperature": 0.3, "seed": 7})),
        request_key("openai", "gpt-5-mini", _request(tools=[])),
        request_key(
            "openai",
            "gpt-5-mini",
            _request(messages=[{"role": "user", "content": "Where is order 1003?"}]),
        ),
    ]
    assert len({key, *variants}) == len(variants) + 1


def test_unset_optional_fields_do_not_change_the_key() -> None:
    plain = ModelRequest(messages=(ChatMessage(role="user", content="hi"),))
    explicit = ModelRequest(
        messages=(ChatMessage(role="user", content="hi"),),
        params=ModelParams(temperature=None),
        tools=(),
    )
    assert request_key("openai", "m", plain) == request_key("openai", "m", explicit)
    tool = ModelTool(name="lookup_order")
    assert tool.description is None


def test_a_response_is_the_assistant_speaking() -> None:
    response = ModelResponse(
        message=ChatMessage(role="assistant", content="It shipped."),
        finish_reason="stop",
        source="live",
    )
    assert response.usage.input_tokens == 0
    with pytest.raises(ValidationError, match="assistant"):
        ModelResponse(
            message=ChatMessage(role="user", content="x"), finish_reason="stop", source="live"
        )
