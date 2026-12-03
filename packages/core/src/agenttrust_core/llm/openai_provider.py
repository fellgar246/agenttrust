"""The OpenAI model provider: Chat Completions through the official ``openai`` package.

Installed with ``agenttrust-core[openai]``. It runs on the host, in the gateway; the agent
runner image does not need it. The key is ``OPENAI_API_KEY``, read when the first call
is made, and it never reaches the sandbox.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any, Final

from agenttrust_core.errors import ModelProviderError, ModelUnavailableError
from agenttrust_core.models.config import ModelConfig
from agenttrust_core.models.domain import TokenUsage
from agenttrust_core.models.llm import (
    ChatMessage,
    FinishReason,
    ModelRequest,
    ModelResponse,
    ToolCallRequest,
)

__all__ = ["KEY_VARIABLE", "OpenAIProvider"]

KEY_VARIABLE: Final = "OPENAI_API_KEY"
_FINISH: Final[dict[str, FinishReason]] = {
    "stop": "stop",
    "tool_calls": "tool_calls",
    "function_call": "tool_calls",
    "length": "length",
    "content_filter": "content_filter",
}
_EMPTY_SCHEMA: Final = {"type": "object", "properties": {}}
_RAW_ARGUMENTS: Final = "_arguments"
"""Key that keeps arguments the model wrote as invalid JSON, so the agent sees them."""


def _message(message: ChatMessage) -> dict[str, Any]:
    if message.role == "tool":
        return {"role": "tool", "tool_call_id": message.tool_call_id, "content": message.content}
    data: dict[str, Any] = {"role": message.role, "content": message.content}
    if message.tool_calls:
        data["tool_calls"] = [
            {
                "id": call.id,
                "type": "function",
                "function": {"name": call.name, "arguments": json.dumps(call.arguments)},
            }
            for call in message.tool_calls
        ]
    return data


def _arguments(raw: str | None) -> dict[str, Any]:
    try:
        parsed = json.loads(raw or "{}")
    except json.JSONDecodeError:
        return {_RAW_ARGUMENTS: raw}
    return parsed if isinstance(parsed, dict) else {_RAW_ARGUMENTS: raw}


def _parameters(request: ModelRequest) -> dict[str, Any]:
    params = request.params
    options: dict[str, Any] = {}
    if params.temperature is not None:
        options["temperature"] = params.temperature
    if params.top_p is not None:
        options["top_p"] = params.top_p
    if params.max_tokens is not None:
        options["max_completion_tokens"] = params.max_tokens
    if params.seed is not None:
        options["seed"] = params.seed
    if params.model_extra:
        options["extra_body"] = dict(params.model_extra)
    return options


class OpenAIProvider:
    """Answers ``ModelRequest`` objects with the OpenAI API."""

    def __init__(
        self,
        key: Callable[[], str | None],
        *,
        client_factory: Callable[[str], Any] | None = None,
    ) -> None:
        """``key`` returns the API key; ``client_factory`` builds the client (for tests)."""
        self._key = key
        self._factory = client_factory if client_factory is not None else _default_client
        self._client: Any = None

    def complete(self, model: ModelConfig, request: ModelRequest) -> ModelResponse:
        """One Chat Completions call.

        Raises:
            ModelUnavailableError: ``OPENAI_API_KEY`` is not set.
            ModelProviderError: OpenAI refused the request or could not be reached.
        """
        client = self._connect()
        tools = [
            {
                "type": "function",
                "function": {
                    "name": tool.name,
                    "description": tool.description or "",
                    "parameters": tool.input_schema or _EMPTY_SCHEMA,
                },
            }
            for tool in request.tools
        ]
        options = _parameters(request)
        if tools:
            options["tools"] = tools
        try:
            completion = client.chat.completions.create(
                model=model.name,
                messages=[_message(message) for message in request.messages],
                **options,
            )
        except Exception as error:
            raise _failure(error) from None
        return _response(completion)

    def _connect(self) -> Any:
        if self._client is None:
            key = self._key()
            if not key:
                raise ModelUnavailableError(
                    f"{KEY_VARIABLE} is not set: put it in the environment or in .env"
                )
            self._client = self._factory(key)
        return self._client


def _default_client(key: str) -> Any:
    import openai  # the optional dependency: only the host that calls OpenAI needs it

    return openai.OpenAI(api_key=key, max_retries=0)


def _response(completion: Any) -> ModelResponse:
    if not completion.choices:
        raise ModelProviderError("OpenAI answered without a choice")
    choice = completion.choices[0]
    message = choice.message
    calls = tuple(
        ToolCallRequest(
            id=call.id,
            name=call.function.name,
            arguments=_arguments(call.function.arguments),
        )
        for call in (message.tool_calls or ())
    )
    content = message.content
    if content is None and not calls:
        content = ""
    usage = completion.usage
    return ModelResponse(
        message=ChatMessage(role="assistant", content=content, tool_calls=calls),
        finish_reason=_FINISH.get(choice.finish_reason or "stop", "stop"),
        usage=TokenUsage(
            input_tokens=usage.prompt_tokens if usage is not None else 0,
            output_tokens=usage.completion_tokens if usage is not None else 0,
        ),
        model_resolved=completion.model,
        source="live",
    )


def _failure(error: Exception) -> ModelProviderError:
    """A provider error. Network failures, 429 and 5xx can be retried; a refusal cannot."""
    status = getattr(error, "status_code", None)
    retryable = status is None or status == 429 or (isinstance(status, int) and status >= 500)
    return ModelProviderError(_explain(error), retryable=retryable)


def _explain(error: Exception) -> str:
    """What went wrong, without the request: no prompt, no key."""
    status = getattr(error, "status_code", None)
    kind = type(error).__name__
    if status == 401:
        return "OpenAI refused the API key (401); check OPENAI_API_KEY"
    if status is not None:
        return f"OpenAI answered {status} ({kind})"
    return f"OpenAI could not be reached ({kind})"
