"""Per-trial caps on model calls and model spend.

The host applies them to the model channel of one attempt. A retry builds a new
budget, so the count starts again. Replayed calls count toward the call cap and add
nothing to the spend: only a live answer (``source == "live"``) costs money. The call
that crosses the spend cap completes, and so do calls already under way when it ends;
the next one is refused without reaching the provider.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from decimal import Decimal

from agenttrust_core.errors import ModelBudgetExceededError, ModelUnavailableError
from agenttrust_core.guards import ModelUsage
from agenttrust_core.models.config.manifest import SandboxLimits
from agenttrust_core.models.llm import ModelRequest, ModelResponse

__all__ = ["TrialModels"]


class TrialModels:
    """The model calls of one attempt of one trial. Safe to call from several threads.

    ``inner`` is the gateway for this trial. ``close`` ends the channel; later calls are
    refused, and closing again does nothing.
    """

    def __init__(
        self, inner: Callable[[ModelRequest], ModelResponse], limits: SandboxLimits
    ) -> None:
        self._inner = inner
        self._call_limit = limits.model_calls
        self._spend_limit = limits.model_usd
        self._lock = threading.Lock()
        self._calls = 0
        self._spend = Decimal(0)
        self._closed = False
        self._answered = 0
        self._tokens = 0
        self._cost = Decimal(0)

    def __call__(self, request: ModelRequest) -> ModelResponse:
        """Answer ``request``, or refuse it when the attempt is over or over budget.

        A call is counted as soon as it is allowed through, including one the provider
        fails. Its cost is added only when it returns an answer.

        Raises:
            ModelUnavailableError: ``close`` has been called.
            ModelBudgetExceededError: the call cap is used up, or the spend so far is
                already at the spend cap. The call that crossed the spend cap was the
                previous one.
        """
        with self._lock:
            if self._closed:
                raise ModelUnavailableError("the trial is over; the model channel is closed")
            if self._calls >= self._call_limit:
                raise ModelBudgetExceededError(
                    f"the trial has made {self._calls} model calls; the limit is "
                    f"{self._call_limit}",
                    limit="model_calls",
                )
            if self._spend_limit is not None and self._spend >= self._spend_limit:
                raise ModelBudgetExceededError(
                    f"the trial's model spend has reached {self._spend} USD; the limit is "
                    f"{self._spend_limit}",
                    limit="model_usd",
                )
            self._calls += 1
        response = self._inner(request)
        with self._lock:
            if response.source == "live":
                self._spend += response.cost_usd
            self._answered += 1
            self._tokens += response.usage.input_tokens + response.usage.output_tokens
            # The same rounding as the ``llm.call`` span, so offline counters agree.
            self._cost += Decimal(str(float(response.cost_usd)))
        return response

    def usage(self) -> ModelUsage:
        """Answered calls, their tokens and their cost so far, as policies see them.

        Unlike the caps, a replayed answer counts with the cost it recorded: this is
        what the ``llm.call`` spans of the trial say, so the offline checker agrees.
        """
        with self._lock:
            return ModelUsage(calls=self._answered, tokens=self._tokens, cost_usd=float(self._cost))

    def close(self) -> None:
        """Refuse every later call. Safe to call more than once."""
        with self._lock:
            self._closed = True
