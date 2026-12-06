"""What an agent asks a model, and what comes back.

The agent never picks the model: the gateway uses ``agent.model`` from the manifest, so
the agent's ``config_hash`` covers it. A request carries the conversation, the tools the
model may call and the generation parameters.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from decimal import Decimal
from typing import Annotated, Any, Final, Literal, Self

import rfc8785
from pydantic import Field, StringConstraints, model_validator

from agenttrust_core.models.base import ATModel, JsonValue, Money, Sha256Digest
from agenttrust_core.models.config.common import ModelParams, ToolName
from agenttrust_core.models.domain.results import TokenUsage

__all__ = [
    "ChatMessage",
    "FinishReason",
    "ModelRequest",
    "ModelResponse",
    "ModelTool",
    "ToolCallRequest",
    "request_key",
    "tool_key",
]

_KEY_PREFIX: Final = b"agenttrust/model_request/v1\n"
_TOOL_KEY_PREFIX: Final = b"agenttrust/tool_call/v1\n"

CallId = Annotated[str, StringConstraints(min_length=1, max_length=256)]
FinishReason = Literal["stop", "tool_calls", "length", "content_filter"]


class ToolCallRequest(ATModel):
    """A tool call the model asks for."""

    id: CallId
    """The provider's id, echoed back in the ``tool`` message that answers it."""
    name: ToolName
    arguments: dict[str, JsonValue] = Field(default_factory=dict)


class ChatMessage(ATModel):
    """One message of the conversation sent to the model."""

    role: Literal["system", "user", "assistant", "tool"]
    content: str | None = None
    tool_calls: tuple[ToolCallRequest, ...] = ()
    """Only on assistant messages."""
    tool_call_id: CallId | None = None
    """Only on ``tool`` messages: the call this message answers."""

    @model_validator(mode="after")
    def _fields_match_the_role(self) -> Self:
        if self.tool_calls and self.role != "assistant":
            raise ValueError("only an assistant message can have tool_calls")
        if (self.role == "tool") != (self.tool_call_id is not None):
            raise ValueError("tool_call_id is set exactly on tool messages")
        if self.role == "assistant":
            if self.content is None and not self.tool_calls:
                raise ValueError("an assistant message needs content or tool_calls")
        elif self.content is None:
            raise ValueError(f"a {self.role} message needs content")
        return self


class ModelTool(ATModel):
    """A tool the model may call: what the provider needs, nothing more."""

    name: ToolName
    description: str | None = None
    input_schema: JsonValue = None


class ModelRequest(ATModel):
    """One call to the model, as the agent makes it."""

    messages: tuple[ChatMessage, ...] = Field(min_length=1)
    tools: tuple[ModelTool, ...] = ()
    params: ModelParams = Field(default_factory=ModelParams)
    """The manifest's parameters, with what the agent overrode for this call."""


class ModelResponse(ATModel):
    """What the model answered, and what it cost."""

    message: ChatMessage
    finish_reason: FinishReason
    usage: TokenUsage = Field(default_factory=TokenUsage)
    model_resolved: str | None = None
    """Exact model version the provider reported."""
    cost_usd: Money = Decimal(0)
    source: Literal["live", "replay"]
    """``live`` when the provider answered, ``replay`` when a cassette did."""

    @model_validator(mode="after")
    def _the_model_answers_as_assistant(self) -> Self:
        if self.message.role != "assistant":
            raise ValueError("a model response is an assistant message")
        return self


def request_key(provider: str, model: str, request: ModelRequest) -> Sha256Digest:
    """Digest of a request for ``provider``/``model``.

    Canonical JSON (RFC 8785) of the request without unset fields, so the key does not
    depend on key order or on optional fields a later version adds. Any change in the
    conversation, the tools, the parameters or the model changes it.
    """
    payload = {
        "model": {"provider": provider, "name": model},
        "request": request.model_dump(mode="json", exclude_none=True),
    }
    return "sha256:" + hashlib.sha256(_KEY_PREFIX + rfc8785.dumps(payload)).hexdigest()


def tool_key(name: str, args: Mapping[str, JsonValue]) -> Sha256Digest:
    """Digest of a tool call: the tool name and its arguments.

    Canonical JSON (RFC 8785), so the key does not depend on argument order. A change
    in the name or any argument changes it. The prefix keeps it distinct from a model
    request key.
    """
    payload: dict[str, Any] = {"args": dict(args), "tool": name}
    return "sha256:" + hashlib.sha256(_TOOL_KEY_PREFIX + rfc8785.dumps(payload)).hexdigest()
