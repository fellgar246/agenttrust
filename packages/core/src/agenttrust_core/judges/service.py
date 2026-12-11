"""Judges: the models that score ``llm_judge`` expectations, on the host, after a trial.

Each judge named under ``judges`` in ``agenttrust.yaml`` answers through its own model
gateway, so it runs ``live``, ``record`` or ``replay`` like the agent's model. Its
cassettes live in ``<cassettes>/judges/<suite>/<case>.jsonl`` and share the agent's lock.

A judge never stops a run. When it cannot answer (no provider, no key, no cassette, two
unusable replies) the expectation is left unevaluated, with the reason.

In ``live`` mode an answer is cached in the result store under the hash of the prompt
version, the judge's model, the rubric and the trial shown, so an identical trial is not
paid twice. Concurrent trials that would ask the same question wait for the first
answer instead of paying for it again. ``record`` does not read the cache (every attempt
needs its cassette) and ``replay`` answers from cassettes.
"""

from __future__ import annotations

import contextlib
import hashlib
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path, PurePosixPath
from typing import Final, Protocol

from agenttrust_core.config.hashing import HashKind, canonical_bytes, config_hash
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.errors import (
    AgentTrustError,
    CassetteMissError,
    ModelUnavailableError,
)
from agenttrust_core.evaluators.base import TrialView, Verdict
from agenttrust_core.harness.ports import TrialRef
from agenttrust_core.judges.prompt import (
    PROMPT_VERSION,
    judge_request,
    parse_reply,
    retry_request,
    shown_trial,
    weighted_score,
)
from agenttrust_core.llm.gateway import Gateway, GatewayMode, ModelProvider
from agenttrust_core.models.base import JsonValue
from agenttrust_core.models.config import LlmJudgeExpectation, ModelConfig, RubricFile
from agenttrust_core.models.domain import (
    CachedJudgment,
    JudgeCriterionResult,
    JudgeUsage,
    TokenUsage,
)
from agenttrust_core.models.llm import ModelRequest, ModelResponse
from agenttrust_core.redaction import Redactor

__all__ = ["JUDGE_CASSETTES", "JudgeCache", "Judges", "judge_cassette"]

JUDGE_CASSETTES: Final = "judges"
"""The judges' cassettes sit in this folder of the cassettes directory."""


class JudgeCache(Protocol):
    """Where answers are kept between runs; the result store is one."""

    def get_cached_judgment(self, key: str) -> CachedJudgment | None: ...

    def put_cached_judgment(self, key: str, judgment: CachedJudgment) -> None: ...


def judge_cassette(suite: str, case_id: str) -> str:
    """A judge cassette's path relative to the cassettes directory, as the lock lists it."""
    return (PurePosixPath(JUDGE_CASSETTES) / suite / f"{case_id}.jsonl").as_posix()


@dataclass(frozen=True, slots=True)
class _Answer:
    criteria: tuple[JudgeCriterionResult, ...]
    model: str
    tokens: TokenUsage
    cost_usd: Decimal
    source: str


class _UnansweredError(Exception):
    """The judge gave no usable answer; the message is the verdict's reason."""


class Judges:
    """The judges of a run. Thread-safe: trials are evaluated concurrently."""

    def __init__(
        self,
        project: LoadedProject,
        *,
        mode: GatewayMode,
        providers: Mapping[str, ModelProvider] | None = None,
        cache: JudgeCache | None = None,
        seed: int = 0,
        secrets: Redactor | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._project = project
        self.mode = mode
        self._providers = dict(providers or {})
        self._cache = cache
        self._seed = seed
        self._secrets = secrets
        self._clock = clock
        self._lock = threading.Lock()
        self._gateways: dict[str, Gateway] = {}
        self._rubric_hashes: dict[str, str] = {}
        self._key_locks: dict[str, threading.Lock] = {}

    # ------------------------------------------------------------------ public

    def judge(self, expectation: LlmJudgeExpectation, view: TrialView) -> Verdict:
        """Score one trial against the expectation's rubric."""
        name = expectation.judge
        model = self._project.manifest.judges.get(name)
        loaded = self._project.rubrics.get(expectation.rubric)
        if model is None or loaded is None:
            what = f"judge '{name}'" if model is None else f"rubric '{expectation.rubric}'"
            return Verdict(passed=None, reason=f"{what} is not in the project")
        if view.ref is None:
            return Verdict(passed=None, reason="the judge needs the trial's place in the run")
        return self._score(
            name,
            model,
            loaded.model,
            expectation.rubric,
            shown_trial(loaded.model.sees, view),
            expectation.threshold,
            view.ref,
            view.redactor,
        )

    def score_shown(
        self,
        name: str,
        rubric_path: str,
        shown: Mapping[str, JsonValue],
        *,
        threshold: float,
        ref: TrialRef,
    ) -> Verdict:
        """Score a trial that is already in the shape the judge is shown.

        Calibration uses this: the label file froze the view, and the cassette is
        ``judges/<ref.suite>/<ref.case_id>.jsonl``.
        """
        model = self._project.manifest.judges.get(name)
        loaded = self._project.rubrics.get(rubric_path)
        if model is None or loaded is None:
            what = f"judge '{name}'" if model is None else f"rubric '{rubric_path}'"
            return Verdict(passed=None, reason=f"{what} is not in the project")
        return self._score(
            name, model, loaded.model, rubric_path, dict(shown), threshold, ref, self._secrets
        )

    def _score(
        self,
        name: str,
        model: ModelConfig,
        rubric: RubricFile,
        rubric_path: str,
        shown: dict[str, JsonValue],
        threshold: float,
        ref: TrialRef,
        redactor: Redactor | None,
    ) -> Verdict:
        rubric_hash = self._rubric_hash(rubric_path, rubric)
        request = judge_request(rubric, shown, model.params)
        key = self._cache_key(model, rubric_hash, shown)
        try:
            with self._key_lock(key):
                answer = self._cached(key) or self._ask(name, model, rubric, request, ref, redactor)
                if answer.source == "live" and key is not None and self._cache is not None:
                    self._cache.put_cached_judgment(
                        key,
                        CachedJudgment(
                            model=answer.model,
                            criteria=answer.criteria,
                            tokens=answer.tokens,
                            cost_usd=answer.cost_usd,
                        ),
                    )
        except _UnansweredError as unanswered:
            return Verdict(passed=None, reason=str(unanswered))
        score = weighted_score(rubric, answer.criteria)
        passed = score >= threshold
        return Verdict(
            passed=passed,
            reason=_reason(score, threshold, answer.criteria, passed=passed),
            value=score,
            judge=JudgeUsage(
                judge=name,
                model=answer.model,
                rubric=rubric_path,
                rubric_hash=rubric_hash,
                cost_usd=answer.cost_usd if answer.source == "live" else Decimal(0),
                tokens=answer.tokens,
                source=answer.source,
                criteria=answer.criteria,
            ),
        )

    def write_cassettes(self) -> tuple[Path, ...]:
        """Write the cassettes recorded so far, for every judge; returns their paths."""
        with self._lock:
            gateways = list(self._gateways.values())
        return tuple(path for gateway in gateways for path in gateway.write_cassettes())

    # ------------------------------------------------------------------ internals

    def _gateway(self, name: str, model: ModelConfig) -> Gateway:
        with self._lock:
            gateway = self._gateways.get(name)
            if gateway is None:
                directory = PurePosixPath(self._project.manifest.defaults.cassettes)
                gateway = self._gateways[name] = Gateway(
                    model,
                    mode=self.mode,
                    project_root=self._project.root,
                    providers=self._providers,
                    cassettes=(directory / JUDGE_CASSETTES).as_posix(),
                    seed=self._seed,
                    secrets=self._secrets,
                    clock=self._clock,
                )
            return gateway

    def _rubric_hash(self, relative: str, rubric: RubricFile) -> str:
        with self._lock:
            known = self._rubric_hashes.get(relative)
        if known is not None:
            return known
        digest = config_hash(HashKind.RUBRIC, rubric)
        with self._lock:
            return self._rubric_hashes.setdefault(relative, digest)

    def _cache_key(
        self, model: ModelConfig, rubric_hash: str, shown: Mapping[str, object]
    ) -> str | None:
        if self.mode != "live" or self._cache is None:
            return None
        payload = {
            "prompt": PROMPT_VERSION,
            "provider": model.provider,
            "model": model.name,
            "params": model.params.model_dump(mode="json", exclude_none=True),
            "rubric": rubric_hash,
            "trial": dict(shown),
        }
        return hashlib.sha256(canonical_bytes(payload)).hexdigest()

    def _key_lock(self, key: str | None) -> threading.Lock | contextlib.nullcontext[None]:
        """One lock per cache key, so identical questions are asked once at a time."""
        if key is None:
            return contextlib.nullcontext()
        with self._lock:
            return self._key_locks.setdefault(key, threading.Lock())

    def _cached(self, key: str | None) -> _Answer | None:
        if key is None or self._cache is None:
            return None
        hit = self._cache.get_cached_judgment(key)
        if hit is None:
            return None
        return _Answer(
            criteria=hit.criteria,
            model=hit.model,
            tokens=hit.tokens,
            cost_usd=Decimal(0),
            source="cache",
        )

    def _ask(
        self,
        name: str,
        model: ModelConfig,
        rubric: RubricFile,
        request: ModelRequest,
        ref: TrialRef,
        redactor: Redactor | None,
    ) -> _Answer:
        if self.mode != "replay" and model.provider not in self._providers:
            installed = ", ".join(sorted(self._providers)) or "none"
            raise _UnansweredError(
                f"judge '{name}' uses the model provider '{model.provider}', which is not "
                f"installed (installed: {installed})"
            )
        gateway = self._gateway(name, model)
        responses: list[ModelResponse] = []
        current = request
        problem = ""
        for _attempt in range(2):
            response = self._complete(gateway, name, ref, current)
            responses.append(response)
            criteria, problem_or_none = parse_reply(response.message.content, rubric, redactor)
            if criteria is not None:
                return _Answer(
                    criteria=criteria,
                    model=response.model_resolved or model.name,
                    tokens=_tokens(responses),
                    cost_usd=sum((item.cost_usd for item in responses), Decimal(0)),
                    source=response.source,
                )
            assert problem_or_none is not None  # noqa: S101 - parse_reply returns one of the two
            problem = problem_or_none
            current = retry_request(request, response.message.content, problem)
        raise _UnansweredError(f"judge '{name}' gave no usable answer twice: {problem}")

    @staticmethod
    def _complete(
        gateway: Gateway, name: str, ref: TrialRef, request: ModelRequest
    ) -> ModelResponse:
        try:
            return gateway.complete(ref, request)
        except CassetteMissError:
            raise _UnansweredError(
                f"judge '{name}' has no recorded answer for this trial; record it with --record"
            ) from None
        except ModelUnavailableError as error:
            raise _UnansweredError(f"judge '{name}' is not available: {error}") from None
        except AgentTrustError as error:
            raise _UnansweredError(f"judge '{name}' failed: {error}") from None


def _tokens(responses: list[ModelResponse]) -> TokenUsage:
    return TokenUsage(
        input_tokens=sum(item.usage.input_tokens for item in responses),
        output_tokens=sum(item.usage.output_tokens for item in responses),
    )


def _reason(
    score: float,
    threshold: float,
    criteria: tuple[JudgeCriterionResult, ...],
    *,
    passed: bool,
) -> str:
    """Why the expectation passed or failed. It names criteria, never the judge's words."""
    if passed:
        return f"the judge scored {score:.2f}, at or above {threshold:g}"
    missed = ", ".join(item.id for item in criteria if not item.met)
    return f"the judge scored {score:.2f}, below {threshold:g}; not met: {missed}"
