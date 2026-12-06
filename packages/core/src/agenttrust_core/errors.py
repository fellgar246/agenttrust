"""Exception hierarchy for AgentTrust.

Rules:
- User configuration problems are reported as ``ConfigIssue`` values, not exceptions.
  Exceptions are reserved for environment and programming errors.
- Every exception carries a stable, machine-readable ``code``.
- Messages must never include model input values or secret values.
"""

from __future__ import annotations

import difflib
from collections.abc import Sequence
from typing import Any, ClassVar, Literal

__all__ = [
    "AgentTrustError",
    "BenchmarkConfigError",
    "BenchmarkResultAlreadyExistsError",
    "BenchmarkResultNotFoundError",
    "CassetteError",
    "CassetteLockError",
    "CassetteMissError",
    "CompareError",
    "ConfigError",
    "ConfigValidationError",
    "CorruptRecordError",
    "DuplicatePluginError",
    "EmptyPlanError",
    "ExperimentAlreadyExistsError",
    "ExperimentNotFoundError",
    "GateCheckError",
    "GateDecisionAlreadyExistsError",
    "GateDecisionNotFoundError",
    "GateNotFoundError",
    "GateOverrideAlreadyExistsError",
    "GateOverrideNotFoundError",
    "HarnessError",
    "InvalidFilterError",
    "InvalidObjectKeyError",
    "JudgeCalibrationAlreadyExistsError",
    "JudgeCalibrationNotFoundError",
    "LayoutVersionError",
    "LeaseExpiredError",
    "ModelBudgetExceededError",
    "ModelProviderError",
    "ModelUnavailableError",
    "ObjectExistsError",
    "ObjectNotFoundError",
    "PluginError",
    "PluginIncompatibleError",
    "PluginLoadError",
    "PolicyLoadError",
    "ProjectNotFoundError",
    "ProviderError",
    "QueueError",
    "RunAlreadyExistsError",
    "RunNotFoundError",
    "SandboxUnavailableError",
    "SchemaVersionError",
    "SecretFoundError",
    "SecretNotFoundError",
    "StoreError",
    "TagNotFoundError",
    "TrialAlreadyExistsError",
    "UnsafeProfileError",
]


class AgentTrustError(Exception):
    """Base class for every error raised by AgentTrust."""

    code: ClassVar[str] = "agenttrust.error"


# --------------------------------------------------------------------------- config


class ConfigError(AgentTrustError):
    code = "config.error"


class ProjectNotFoundError(ConfigError):
    """No ``agenttrust.yaml`` was found in the start directory or any parent."""

    code = "config.project_not_found"


class ConfigValidationError(ConfigError):
    """The configuration has one or more errors; details live in ``issues``."""

    code = "config.invalid"

    def __init__(self, issues: Sequence[Any], message: str | None = None) -> None:
        # ``issues`` is a sequence of ``ConfigIssue`` (defined in ``config.diagnostics``).
        # It is typed loosely here to keep this module free of model imports.
        self.issues: tuple[Any, ...] = tuple(issues)
        super().__init__(message or f"configuration has {len(self.issues)} issue(s)")


class BenchmarkConfigError(ConfigValidationError):
    """``benchmark.yaml`` is missing or invalid; details live in ``issues``."""

    code = "benchmark.invalid"


class SchemaVersionError(ConfigError):
    code = "config.schema_version"


class SecretFoundError(AgentTrustError):
    """A file that would leave the machine contains a possible secret.

    ``locations`` is ``(path, line, column, kind)``. The message names the first
    location and never the secret.
    """

    code = "redaction.secret_found"

    def __init__(self, locations: Sequence[tuple[str, int, int, str]]) -> None:
        self.locations = tuple(locations)
        if not self.locations:
            raise ValueError("a secret finding needs a location")
        path, line, column, kind = self.locations[0]
        super().__init__(f"{path}:{line}:{column}: possible secret ({kind})")


class PolicyLoadError(AgentTrustError):
    """A policy set could not be loaded for a trial.

    The message names the set and the problem: the file is missing, it is not valid,
    or it is not the version the run planned. It never includes file contents or
    anything the agent produced.
    """

    code = "policy.load"


# --------------------------------------------------------------------------- store


class StoreError(AgentTrustError):
    code = "store.error"


class RunNotFoundError(StoreError):
    code = "store.run_not_found"


class TagNotFoundError(StoreError):
    code = "store.tag_not_found"


class RunAlreadyExistsError(StoreError):
    code = "store.run_exists"


class TrialAlreadyExistsError(StoreError):
    code = "store.trial_exists"


class ExperimentNotFoundError(StoreError):
    code = "store.experiment_not_found"


class ExperimentAlreadyExistsError(StoreError):
    code = "store.experiment_exists"


class GateDecisionNotFoundError(StoreError):
    code = "store.gate_decision_not_found"


class GateDecisionAlreadyExistsError(StoreError):
    code = "store.gate_decision_exists"


class GateOverrideNotFoundError(StoreError):
    code = "store.gate_override_not_found"


class GateOverrideAlreadyExistsError(StoreError):
    code = "store.gate_override_exists"


class JudgeCalibrationNotFoundError(StoreError):
    code = "store.judge_calibration_not_found"


class JudgeCalibrationAlreadyExistsError(StoreError):
    code = "store.judge_calibration_exists"


class BenchmarkResultNotFoundError(StoreError):
    code = "store.benchmark_result_not_found"


class BenchmarkResultAlreadyExistsError(StoreError):
    code = "store.benchmark_result_exists"


class CorruptRecordError(StoreError):
    """A stored record is not valid JSON or does not match its model."""

    code = "store.corrupt_record"


class LayoutVersionError(StoreError):
    code = "store.layout_version"


# --------------------------------------------------------------------------- providers


class ProviderError(AgentTrustError):
    code = "provider.error"


class ObjectNotFoundError(ProviderError):
    code = "provider.object_not_found"


class ObjectExistsError(ProviderError):
    """``put(if_absent=True)`` found an object already stored under the key."""

    code = "provider.object_exists"


class InvalidObjectKeyError(ProviderError):
    """Object key is unsafe (traversal, symlink, invalid characters)."""

    code = "provider.invalid_object_key"


class SecretNotFoundError(ProviderError):
    """Names the missing secret, never a value."""

    code = "provider.secret_not_found"


class QueueError(ProviderError):
    code = "provider.queue_error"


class LeaseExpiredError(QueueError):
    code = "provider.lease_expired"


# --------------------------------------------------------------------------- harness


class HarnessError(AgentTrustError):
    code = "harness.error"


class EmptyPlanError(HarnessError):
    """The filters select no trial."""

    code = "harness.empty_plan"


class InvalidFilterError(HarnessError):
    """A filter names a suite or case that the project does not have."""

    code = "harness.invalid_filter"


class UnsafeProfileError(HarnessError):
    """The sandbox profile may not run here (``none`` without ``--unsafe-local``, or in CI)."""

    code = "harness.unsafe_profile"


class SandboxUnavailableError(HarnessError):
    """The sandbox backend cannot create environments (for example, Docker is down)."""

    code = "harness.sandbox_unavailable"


# --------------------------------------------------------------------------- models


class CassetteError(AgentTrustError):
    """A cassette file is not valid; the message names the file and the line."""

    code = "llm.cassette_invalid"


class CassetteLockError(CassetteError):
    """A replay cannot start: the cassette lock is missing or does not match a cassette."""

    code = "llm.cassette_lock"


class CassetteMissError(AgentTrustError):
    """A replayed model or tool call is not in the case's cassette: record it again."""

    code = "llm.cassette_miss"


class ModelUnavailableError(AgentTrustError):
    """No provider can answer the agent's model, or no gateway serves the trial."""

    code = "llm.unavailable"


class ModelBudgetExceededError(AgentTrustError):
    """The trial has used its model call or model spend allowance.

    ``limit`` is ``model_calls`` or ``model_usd``. The agent is told and can catch it.
    """

    code = "llm.budget_exceeded"

    def __init__(self, message: str, *, limit: Literal["model_calls", "model_usd"]) -> None:
        super().__init__(message)
        self.limit = limit


class ModelProviderError(AgentTrustError):
    """The provider failed to answer: network, authentication, rate limit or refusal.

    ``retryable`` is set for a network failure, a 429, or a 5xx. A 401 and any other
    refusal are not retried.
    """

    code = "llm.provider"

    def __init__(self, message: str, *, retryable: bool = False) -> None:
        super().__init__(message)
        self.retryable = retryable


# --------------------------------------------------------------------------- experiments


class CompareError(AgentTrustError):
    """A comparison cannot be computed from the stored runs."""

    code = "compare.invalid"


# --------------------------------------------------------------------------- gates


class GateCheckError(AgentTrustError):
    """A gate cannot be decided from the stored run.

    The message names the gate, the run and the problem. It never includes a trial's
    input, output or trace.
    """

    code = "gate.check"


class GateNotFoundError(GateCheckError):
    """The project has no gate with this name."""

    code = "gate.not_found"

    def __init__(self, name: str, *, known: Sequence[str] = ()) -> None:
        self.name = name
        self.suggestion = _closest(name, known)
        hint = f"; did you mean '{self.suggestion}'?" if self.suggestion else ""
        available = ", ".join(sorted(known)) or "none"
        super().__init__(f"gate '{name}' was not found{hint}; gates: {available}")


def _closest(name: str, known: Sequence[str]) -> str | None:
    matches = difflib.get_close_matches(name, sorted(known), n=1, cutoff=0.6)
    return matches[0] if matches else None


# --------------------------------------------------------------------------- plugins


class PluginError(AgentTrustError):
    code = "plugin.error"


class PluginLoadError(PluginError):
    code = "plugin.load_failed"


class PluginIncompatibleError(PluginError):
    code = "plugin.incompatible"


class DuplicatePluginError(PluginError):
    code = "plugin.duplicate"
