"""Per-trial caps on model calls and model spend."""

from __future__ import annotations

import threading
from decimal import Decimal
from typing import Literal

import pytest

from agenttrust_core.errors import (
    ModelBudgetExceededError,
    ModelProviderError,
    ModelUnavailableError,
)
from agenttrust_core.guards import ModelUsage
from agenttrust_core.llm import model_error
from agenttrust_core.llm.budget import TrialModels
from agenttrust_core.models.config import SandboxLimits
from agenttrust_core.models.domain import TokenUsage
from agenttrust_core.models.llm import ChatMessage, ModelRequest, ModelResponse


def _request() -> ModelRequest:
    return ModelRequest(messages=(ChatMessage(role="user", content="hi"),))


def _response(cost: str, source: Literal["live", "replay"] = "live") -> ModelResponse:
    return ModelResponse(
        message=ChatMessage(role="assistant", content="ok"),
        finish_reason="stop",
        usage=TokenUsage(input_tokens=1, output_tokens=1),
        cost_usd=Decimal(cost),
        source=source,
    )


def test_the_call_cap_stops_before_the_provider() -> None:
    calls: list[ModelRequest] = []

    def inner(request: ModelRequest) -> ModelResponse:
        calls.append(request)
        return _response("0")

    budget = TrialModels(inner, SandboxLimits(model_calls=2))
    budget(_request())
    budget(_request())
    with pytest.raises(ModelBudgetExceededError, match="2 model calls") as caught:
        budget(_request())
    assert caught.value.limit == "model_calls"
    assert caught.value.code == "llm.budget_exceeded"
    assert len(calls) == 2


def test_the_spend_cap_lets_the_crossing_call_complete() -> None:
    calls: list[str] = []

    def inner(request: ModelRequest) -> ModelResponse:
        calls.append("served")
        return _response("0.60")

    budget = TrialModels(inner, SandboxLimits(model_calls=10, model_usd=Decimal("1")))
    budget(_request())
    budget(_request())
    with pytest.raises(ModelBudgetExceededError, match="the limit is 1") as caught:
        budget(_request())
    assert caught.value.limit == "model_usd"
    assert len(calls) == 2
    info = model_error(caught.value)
    assert info.type == "ModelBudgetExceeded"
    assert info.code == "llm.budget_exceeded"
    assert info.retryable is False


def test_replay_counts_calls_and_not_spend() -> None:
    calls: list[str] = []

    def inner(request: ModelRequest) -> ModelResponse:
        calls.append("served")
        return _response("5", source="replay")

    budget = TrialModels(
        inner,
        SandboxLimits(model_calls=2, model_usd=Decimal("0.01")),
    )
    budget(_request())
    budget(_request())
    with pytest.raises(ModelBudgetExceededError) as caught:
        budget(_request())
    assert caught.value.limit == "model_calls"
    assert len(calls) == 2


def test_a_failed_call_still_uses_one_of_the_allowance() -> None:
    def inner(request: ModelRequest) -> ModelResponse:
        raise ModelProviderError("could not be reached", retryable=True)

    budget = TrialModels(inner, SandboxLimits(model_calls=1))
    with pytest.raises(ModelProviderError):
        budget(_request())
    with pytest.raises(ModelBudgetExceededError) as caught:
        budget(_request())
    assert caught.value.limit == "model_calls"


def test_concurrent_calls_never_exceed_the_call_cap() -> None:
    limit = 5
    served: list[int] = []
    lock = threading.Lock()

    def inner(request: ModelRequest) -> ModelResponse:
        with lock:
            served.append(1)
        return _response("0")

    budget = TrialModels(inner, SandboxLimits(model_calls=limit))
    errors: list[ModelBudgetExceededError] = []

    def worker() -> None:
        try:
            budget(_request())
        except ModelBudgetExceededError as error:
            errors.append(error)

    threads = [threading.Thread(target=worker) for _ in range(limit + 4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(served) == limit
    assert len(errors) == 4
    assert {error.limit for error in errors} == {"model_calls"}


def test_close_refuses_later_calls() -> None:
    calls: list[str] = []

    def inner(request: ModelRequest) -> ModelResponse:
        calls.append("served")
        return _response("0")

    budget = TrialModels(inner, SandboxLimits(model_calls=5))
    budget.close()
    budget.close()
    with pytest.raises(ModelUnavailableError, match="the model channel is closed"):
        budget(_request())
    assert calls == []


def test_usage_counts_answered_calls_with_the_cost_they_report() -> None:
    answers = iter([_response("0.10"), _response("0.20", source="replay")])

    def inner(request: ModelRequest) -> ModelResponse:
        return next(answers)

    budget = TrialModels(inner, SandboxLimits(model_calls=5))
    assert budget.usage() == ModelUsage()
    budget(_request())
    budget(_request())
    # The replayed answer counts too: this is what the ``llm.call`` spans record.
    assert budget.usage() == ModelUsage(calls=2, tokens=4, cost_usd=0.3)


def test_usage_leaves_out_a_call_that_failed() -> None:
    def inner(request: ModelRequest) -> ModelResponse:
        raise ModelProviderError("could not be reached", retryable=False)

    budget = TrialModels(inner, SandboxLimits(model_calls=5))
    with pytest.raises(ModelProviderError):
        budget(_request())
    assert budget.usage() == ModelUsage()
