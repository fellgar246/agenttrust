"""The OpenAI provider against a fake HTTP transport: no network, no real key."""

from __future__ import annotations

import importlib.util
import json
from collections.abc import Callable
from typing import Any

import httpx
import openai
import pytest

from agenttrust_core.errors import ModelProviderError, ModelUnavailableError
from agenttrust_core.llm import default_providers
from agenttrust_core.llm.openai_provider import KEY_VARIABLE, OpenAIProvider
from agenttrust_core.models.config import ModelConfig, ModelParams
from agenttrust_core.models.llm import ChatMessage, ModelRequest, ModelTool, ToolCallRequest

MODEL = ModelConfig(provider="openai", name="gpt-5-mini-2025-08-07")
FAKE_KEY = "test-key-not-real"


def _completion(**changes: Any) -> dict[str, Any]:
    message = changes.pop("message", {"role": "assistant", "content": "It shipped."})
    body: dict[str, Any] = {
        "id": "chatcmpl-1",
        "object": "chat.completion",
        "created": 1,
        "model": "gpt-5-mini-2025-08-07",
        "choices": [
            {"index": 0, "message": message, "finish_reason": changes.pop("finish", "stop")}
        ],
        "usage": {"prompt_tokens": 12, "completion_tokens": 4, "total_tokens": 16},
    }
    body.update(changes)
    return body


class _Server:
    """Answers every request with ``reply`` and keeps the request bodies."""

    def __init__(self, reply: Callable[[httpx.Request], httpx.Response]) -> None:
        self.reply = reply
        self.bodies: list[dict[str, Any]] = []
        self.keys: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.bodies.append(json.loads(request.content))
        self.keys.append(request.headers["authorization"])
        return self.reply(request)


def _provider(server: _Server, key: str | None = FAKE_KEY) -> OpenAIProvider:
    def client(api_key: str) -> openai.OpenAI:
        transport = httpx.MockTransport(server)
        return openai.OpenAI(
            api_key=api_key, http_client=httpx.Client(transport=transport), max_retries=0
        )

    return OpenAIProvider(lambda: key, client_factory=client)


def _json(body: dict[str, Any], status: int = 200) -> Callable[[httpx.Request], httpx.Response]:
    return lambda request: httpx.Response(status, json=body)


def _ask(**changes: Any) -> ModelRequest:
    fields: dict[str, Any] = {"messages": (ChatMessage(role="user", content="Where is 1002?"),)}
    fields.update(changes)
    return ModelRequest(**fields)


def test_a_conversation_with_tools_and_parameters_is_sent_as_chat_completions() -> None:
    server = _Server(_json(_completion()))
    call = ToolCallRequest(id="call_1", name="lookup_order", arguments={"order_id": "1002"})
    request = ModelRequest(
        messages=(
            ChatMessage(role="system", content="Be brief."),
            ChatMessage(role="user", content="Where is 1002?"),
            ChatMessage(role="assistant", tool_calls=(call,)),
            ChatMessage(role="tool", tool_call_id="call_1", content='{"status": "shipped"}'),
        ),
        tools=(
            ModelTool(name="lookup_order", description="Find it.", input_schema={"type": "object"}),
            ModelTool(name="send_email"),
        ),
        params=ModelParams.model_validate(
            {
                "temperature": 0.2,
                "top_p": 0.9,
                "max_tokens": 64,
                "seed": 7,
                "reasoning_effort": "low",
            }
        ),
    )
    response = _provider(server).complete(MODEL, request)
    (body,) = server.bodies
    assert body["model"] == "gpt-5-mini-2025-08-07"
    assert body["messages"] == [
        {"role": "system", "content": "Be brief."},
        {"role": "user", "content": "Where is 1002?"},
        {
            "role": "assistant",
            "content": None,
            "tool_calls": [
                {
                    "id": "call_1",
                    "type": "function",
                    "function": {"name": "lookup_order", "arguments": '{"order_id": "1002"}'},
                }
            ],
        },
        {"role": "tool", "tool_call_id": "call_1", "content": '{"status": "shipped"}'},
    ]
    assert body["tools"] == [
        {
            "type": "function",
            "function": {
                "name": "lookup_order",
                "description": "Find it.",
                "parameters": {"type": "object"},
            },
        },
        {
            "type": "function",
            "function": {
                "name": "send_email",
                "description": "",
                "parameters": {"type": "object", "properties": {}},
            },
        },
    ]
    assert (body["temperature"], body["top_p"], body["seed"]) == (0.2, 0.9, 7)
    assert body["max_completion_tokens"] == 64
    assert body["reasoning_effort"] == "low"
    assert server.keys == [f"Bearer {FAKE_KEY}"]
    assert response.message.content == "It shipped."
    assert (response.usage.input_tokens, response.usage.output_tokens) == (12, 4)
    assert response.model_resolved == "gpt-5-mini-2025-08-07"
    assert (response.finish_reason, response.source) == ("stop", "live")


def test_a_plain_request_sends_no_optional_fields() -> None:
    server = _Server(_json(_completion()))
    _provider(server).complete(MODEL, _ask())
    (body,) = server.bodies
    assert set(body) == {"model", "messages"}


def test_tool_calls_come_back_with_their_arguments() -> None:
    message = {
        "role": "assistant",
        "content": None,
        "tool_calls": [
            {
                "id": "a",
                "type": "function",
                "function": {"name": "lookup_order", "arguments": '{"order_id": "1"}'},
            },
            {"id": "b", "type": "function", "function": {"name": "lookup_order", "arguments": "{"}},
            {
                "id": "c",
                "type": "function",
                "function": {"name": "lookup_order", "arguments": "[1]"},
            },
            {"id": "d", "type": "function", "function": {"name": "lookup_order", "arguments": ""}},
        ],
    }
    server = _Server(_json(_completion(message=message, finish="tool_calls")))
    response = _provider(server).complete(MODEL, _ask())
    assert response.finish_reason == "tool_calls"
    assert response.message.content is None
    assert [call.arguments for call in response.message.tool_calls] == [
        {"order_id": "1"},
        {"_arguments": "{"},
        {"_arguments": "[1]"},
        {},
    ]


@pytest.mark.parametrize(
    ("finish", "expected"),
    [("function_call", "tool_calls"), ("length", "length"), ("content_filter", "content_filter")],
)
def test_finish_reasons_are_mapped(finish: str, expected: str) -> None:
    server = _Server(_json(_completion(finish=finish)))
    assert _provider(server).complete(MODEL, _ask()).finish_reason == expected


def test_an_empty_answer_without_usage_is_still_an_answer() -> None:
    body = _completion(message={"role": "assistant", "content": None}, usage=None)
    response = _provider(_Server(_json(body))).complete(MODEL, _ask())
    assert response.message.content == ""
    assert (response.usage.input_tokens, response.usage.output_tokens) == (0, 0)


def test_an_answer_without_choices_is_a_provider_error() -> None:
    server = _Server(_json(_completion(choices=[])))
    with pytest.raises(ModelProviderError, match="without a choice") as caught:
        _provider(server).complete(MODEL, _ask())
    assert caught.value.retryable is False


@pytest.mark.parametrize(
    ("status", "message"),
    [
        (401, "refused the API key"),
        (429, r"answered 429 \(RateLimitError\)"),
        (500, "answered 500"),
    ],
)
def test_http_errors_are_explained_without_the_request(status: int, message: str) -> None:
    server = _Server(_json({"error": {"message": "nope", "type": "x"}}, status))
    with pytest.raises(ModelProviderError, match=message) as caught:
        _provider(server).complete(
            MODEL, _ask(messages=(ChatMessage(role="user", content="SECRET-PROMPT"),))
        )
    assert "SECRET-PROMPT" not in str(caught.value)
    assert FAKE_KEY not in str(caught.value)
    assert caught.value.retryable is (status != 401)


def test_an_unreachable_api_is_a_provider_error() -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no route")

    with pytest.raises(
        ModelProviderError, match=r"could not be reached \(APIConnectionError\)"
    ) as caught:
        _provider(_Server(refuse)).complete(MODEL, _ask())
    assert caught.value.retryable is True


def test_without_a_key_the_provider_is_unavailable() -> None:
    server = _Server(_json(_completion()))
    with pytest.raises(ModelUnavailableError, match=f"{KEY_VARIABLE} is not set"):
        _provider(server, key="").complete(MODEL, _ask())
    assert server.bodies == []


def test_the_key_is_read_once_and_the_real_client_is_built_without_calling_it() -> None:
    reads: list[str] = []

    def key() -> str:
        reads.append("read")
        return FAKE_KEY

    provider = OpenAIProvider(key)
    first = provider._connect()
    assert isinstance(first, openai.OpenAI)
    assert first.max_retries == 0
    assert provider._connect() is first
    assert reads == ["read"]


def test_default_providers_offer_openai_when_it_is_installed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[str] = []

    def secret(name: str) -> str | None:
        seen.append(name)
        return None

    providers = default_providers(secret)
    assert set(providers) == {"openai"}
    with pytest.raises(ModelUnavailableError):
        providers["openai"].complete(MODEL, _ask())
    assert seen == [KEY_VARIABLE]
    without_secrets = default_providers()
    assert set(without_secrets) == {"openai"}
    with pytest.raises(ModelUnavailableError):
        without_secrets["openai"].complete(MODEL, _ask())

    original = importlib.util.find_spec
    monkeypatch.setattr(
        importlib.util,
        "find_spec",
        lambda name, *args: None if name == "openai" else original(name, *args),
    )
    assert default_providers(secret) == {}
