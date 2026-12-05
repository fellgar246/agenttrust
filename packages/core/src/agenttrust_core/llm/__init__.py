"""Model calls: the request and response contract, cassettes and prices.

The agent asks for a completion through the runner; the gateway on the host answers
from the provider or from a cassette. Nothing here talks to a provider.
"""

from agenttrust_core.llm.budget import TrialModels
from agenttrust_core.llm.cassettes import (
    CASSETTE_FORMAT,
    Cassette,
    CassetteEntry,
    CassetteHeader,
    CassetteRecorder,
    Occurrences,
    cassette_path,
    cassette_seeds,
    read_cassette,
    write_cassette,
)
from agenttrust_core.llm.gateway import (
    PROVIDER_KEYS,
    Gateway,
    GatewayMode,
    ModelProvider,
    default_providers,
    model_error,
)
from agenttrust_core.llm.pricing import PRICES, PRICES_AS_OF, cost_usd, pricing_for
from agenttrust_core.models.llm import (
    ChatMessage,
    FinishReason,
    ModelRequest,
    ModelResponse,
    ModelTool,
    ToolCallRequest,
    request_key,
)

__all__ = [
    "CASSETTE_FORMAT",
    "PRICES",
    "PRICES_AS_OF",
    "PROVIDER_KEYS",
    "Cassette",
    "CassetteEntry",
    "CassetteHeader",
    "CassetteRecorder",
    "ChatMessage",
    "FinishReason",
    "Gateway",
    "GatewayMode",
    "ModelProvider",
    "ModelRequest",
    "ModelResponse",
    "ModelTool",
    "Occurrences",
    "ToolCallRequest",
    "TrialModels",
    "cassette_path",
    "cassette_seeds",
    "cost_usd",
    "default_providers",
    "model_error",
    "pricing_for",
    "read_cassette",
    "request_key",
    "write_cassette",
]
