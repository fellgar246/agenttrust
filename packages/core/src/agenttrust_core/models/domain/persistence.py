"""On-disk envelopes of the local result store.

A ``RunManifest`` cannot hold a secret value by construction: configuration is
snapshotted uninterpolated and ``VariableUse.value`` must be ``None`` for secrets.
"""

from __future__ import annotations

from typing import Literal, Self

from pydantic import Field, model_validator

from agenttrust_core.models.base import (
    ATModel,
    RelPath,
    Sha256Digest,
)
from agenttrust_core.models.domain._common import NonEmptyStr
from agenttrust_core.models.domain.agent import AgentVersion, SuiteVersion
from agenttrust_core.models.domain.results import Finding, Score, Trial, Violation
from agenttrust_core.models.domain.run import Run


class VariableUse(ATModel):
    """One use of a ``${VAR}`` reference in the project manifest."""

    name: NonEmptyStr
    secret: bool
    source: Literal["env", "dotenv", "default", "secret_store", "unresolved"]
    value: str | None = None
    """Resolved value; always ``None`` for secrets and unresolved variables."""
    file: str
    path: str
    """Field where the variable was used, e.g. ``agent.model.params.api_key``."""

    @model_validator(mode="after")
    def _never_store_secret_values(self) -> Self:
        if self.secret and self.value is not None:
            raise ValueError("secret variables must not carry a value")
        if self.source == "unresolved" and self.value is not None:
            raise ValueError("unresolved variables must not carry a value")
        return self


class SnapshotFile(ATModel):
    path: RelPath
    sha256: Sha256Digest
    """Digest of the raw, uninterpolated bytes stored next to the manifest."""


class ConfigSnapshot(ATModel):
    files: tuple[SnapshotFile, ...] = ()
    variables: tuple[VariableUse, ...] = ()


class RunManifest(ATModel):
    """On-disk record of a run (``runs/<run_id>/manifest.json``)."""

    layout_version: Literal[1] = 1
    run: Run
    agent_version: AgentVersion
    suites: tuple[SuiteVersion, ...] = ()
    config_snapshot: ConfigSnapshot = Field(default_factory=ConfigSnapshot)

    @model_validator(mode="after")
    def _parts_are_consistent(self) -> Self:
        if self.run.agent_version_id != self.agent_version.id:
            raise ValueError("run.agent_version_id does not match agent_version.id")
        names = [suite.name for suite in self.suites]
        if len(names) != len(set(names)):
            raise ValueError("suites lists the same suite more than once")
        declared = {(ref.name, ref.config_hash) for ref in self.run.suite_versions}
        stored = {(suite.name, suite.config_hash) for suite in self.suites}
        if declared != stored:
            raise ValueError("suites do not match run.suite_versions")
        return self


class TrialRecord(ATModel):
    """On-disk record of a trial with everything evaluated on it."""

    trial: Trial
    scores: tuple[Score, ...] = ()
    findings: tuple[Finding, ...] = ()
    violations: tuple[Violation, ...] = ()

    @model_validator(mode="after")
    def _children_belong_to_trial(self) -> Self:
        children: tuple[Score | Finding | Violation, ...] = (
            *self.scores,
            *self.findings,
            *self.violations,
        )
        if any(child.trial_id != self.trial.id for child in children):
            raise ValueError("scores, findings and violations must reference this trial")
        return self
