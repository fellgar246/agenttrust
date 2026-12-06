"""The model gateway: answers the agent's model calls from outside the sandbox.

The runner sends each call to the host, where the gateway answers it with the agent's
configured model (``agent.model``), in one of three modes:

- ``live``: the provider answers;
- ``record``: the provider answers and the call is kept for the case's cassette, which
  ``write_cassettes`` writes when the run ends;
- ``replay``: the case's cassette answers, without network or key.

The gateway holds the provider key; the sandbox never sees it. Cost is filled in from
the price table when the provider did not report it.
"""

from __future__ import annotations

import importlib.util
import threading
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Final, Literal, Protocol

from agenttrust_core.errors import AgentTrustError, ModelUnavailableError
from agenttrust_core.harness.ports import TrialRef
from agenttrust_core.llm.cassettes import (
    Cassette,
    CassetteHeader,
    CassetteRecorder,
    Occurrences,
    cassette_path,
    read_cassette,
    write_cassette,
)
from agenttrust_core.llm.pricing import cost_usd, pricing_for
from agenttrust_core.models.config import ModelConfig
from agenttrust_core.models.domain import ErrorInfo
from agenttrust_core.models.llm import ModelRequest, ModelResponse, request_key
from agenttrust_core.redaction import Redactor

__all__ = [
    "PROVIDER_KEYS",
    "Gateway",
    "GatewayMode",
    "ModelProvider",
    "default_providers",
    "model_error",
]

GatewayMode = Literal["live", "record", "replay"]


class ModelProvider(Protocol):
    """Calls one provider's API for a configured model."""

    def complete(self, model: ModelConfig, request: ModelRequest) -> ModelResponse:
        """The provider's answer; ``ModelProviderError`` when it fails."""
        ...


PROVIDER_KEYS: Final = {"openai": "OPENAI_API_KEY"}
"""The variable that holds each provider's API key."""


def _no_secret(name: str) -> str | None:
    return None


def default_providers(
    secret: Callable[[str], str | None] = _no_secret,
) -> dict[str, ModelProvider]:
    """The providers this installation can call, by ``agent.model.provider``.

    ``secret`` looks up a provider's key by name when its first call is made. OpenAI is
    available when the ``openai`` package is installed (``agenttrust-core[openai]``).
    """
    providers: dict[str, ModelProvider] = {}
    if importlib.util.find_spec("openai") is not None:
        from agenttrust_core.llm.openai_provider import KEY_VARIABLE, OpenAIProvider

        providers["openai"] = OpenAIProvider(lambda: secret(KEY_VARIABLE))
    return providers


def model_error(error: Exception) -> ErrorInfo:
    """What the agent is told when the gateway could not answer.

    An ``AgentTrustError`` keeps its code, and its type without the ``Error`` suffix
    (``CassetteMiss``). Anything else is reported as a gateway failure.
    """
    kind = type(error).__name__.removesuffix("Error") or type(error).__name__
    retryable = bool(getattr(error, "retryable", False))
    if isinstance(error, AgentTrustError):
        return ErrorInfo(type=kind, message=str(error), code=error.code, retryable=retryable)
    return ErrorInfo(
        type="ModelGatewayError",
        message=f"the model gateway failed: {kind}: {error}",
        code="llm.gateway",
        retryable=retryable,
    )


class Gateway:
    """The ``ModelGateway`` of a run. Thread-safe: trials run concurrently."""

    def __init__(
        self,
        model: ModelConfig,
        *,
        mode: GatewayMode,
        project_root: Path,
        providers: Mapping[str, ModelProvider] | None = None,
        cassettes: str = "cassettes",
        seed: int = 0,
        secrets: Redactor | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self.model = model
        self.mode = mode
        self._root = project_root
        self._providers = dict(providers or {})
        self._directory = cassettes
        self._seed = seed
        self._secrets = secrets
        self._clock = clock
        self._lock = threading.Lock()
        self._cassettes: dict[tuple[str, str], Cassette] = {}
        self._occurrences: dict[tuple[str, str], Occurrences] = {}
        self._recorders: dict[tuple[str, str], CassetteRecorder] = {}

    def complete(self, trial: TrialRef, request: ModelRequest) -> ModelResponse:
        """Answer one call of ``trial``.

        Raises:
            ModelUnavailableError: no provider is installed for the model.
            ModelProviderError: the provider failed.
            CassetteMissError: in ``replay``, the call or the cassette is missing.
            CassetteError: in ``replay``, the cassette is not valid.
        """
        key = request_key(self.model.provider, self.model.name, request)
        if self.mode == "replay":
            return self._replay(trial, key)
        response = self._live(request)
        if self.mode == "record":
            self._recorder(trial).record(trial.attempt, key, request, response, trial.variant)
        return response

    def cassette_for(self, trial: TrialRef) -> Cassette:
        """The cassette of this case, loaded once and shared with the tool broker."""
        case = (trial.suite, trial.case_id)
        with self._lock:
            cassette = self._cassettes.get(case)
        if cassette is not None:
            return cassette
        path = cassette_path(self._root, self._directory, *case)
        loaded = read_cassette(path)
        with self._lock:
            return self._cassettes.setdefault(case, loaded)

    def recorder_for(self, trial: TrialRef) -> CassetteRecorder:
        """The recorder of this case, shared with the tool broker."""
        return self._recorder(trial)

    def redact(self, *values: str) -> None:
        """Redact exact values from every cassette this gateway writes."""
        if self._secrets is None:
            self._secrets = Redactor(values)
            return
        self._secrets.add(*values)

    def reset(self, trial: TrialRef) -> None:
        """Drop this trial's recorded calls and replay counts, so a retry starts clean."""
        case = (trial.suite, trial.case_id)
        with self._lock:
            recorder = self._recorders.get(case)
            occurrences = self._occurrences.get(case)
        if recorder is not None:
            recorder.discard(trial.attempt, trial.variant)
        if occurrences is not None:
            occurrences.reset(trial.attempt, trial.variant)

    def write_cassettes(self) -> tuple[Path, ...]:
        """Write the cassette of every case recorded so far; returns their paths."""
        with self._lock:
            recorded = dict(self._recorders)
        written: list[Path] = []
        for (suite, case_id), recorder in sorted(recorded.items()):
            path = cassette_path(self._root, self._directory, suite, case_id)
            write_cassette(
                path,
                recorder.header,
                recorder.entries,
                tool_entries=recorder.tool_entries,
                secrets=self._secrets,
            )
            written.append(path)
        return tuple(written)

    # ------------------------------------------------------------------ internals

    def _live(self, request: ModelRequest) -> ModelResponse:
        provider = self._providers.get(self.model.provider)
        if provider is None:
            installed = ", ".join(sorted(self._providers)) or "none"
            raise ModelUnavailableError(
                f"no model provider '{self.model.provider}' is installed for the agent's "
                f"model (installed: {installed})"
            )
        response = provider.complete(self.model, request)
        update: dict[str, object] = {"source": "live"}
        pricing = pricing_for(self.model)
        if response.cost_usd == 0 and pricing is not None:
            update["cost_usd"] = cost_usd(pricing, response.usage)
        return response.model_copy(update=update)

    def _replay(self, trial: TrialRef, key: str) -> ModelResponse:
        case = (trial.suite, trial.case_id)
        with self._lock:
            cassette = self._cassettes.get(case)
            occurrences = self._occurrences.setdefault(case, Occurrences())
        if cassette is None:
            path = cassette_path(self._root, self._directory, *case)
            cassette = read_cassette(path)
            with self._lock:
                cassette = self._cassettes.setdefault(case, cassette)
        occurrence = occurrences.next(trial.attempt, key, trial.variant)
        return cassette.response(trial.attempt, key, occurrence, trial.variant)

    def _recorder(self, trial: TrialRef) -> CassetteRecorder:
        case = (trial.suite, trial.case_id)
        with self._lock:
            recorder = self._recorders.get(case)
            if recorder is None:
                header = CassetteHeader(
                    provider=self.model.provider,
                    model=self.model.name,
                    seed=self._seed,
                    recorded_at=self._clock(),
                )
                recorder = self._recorders[case] = CassetteRecorder(header)
            return recorder
