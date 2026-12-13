"""Versioned evidence of unstable cases in a project."""

from __future__ import annotations

from typing import Annotated, Self

from pydantic import Field, model_validator

from agenttrust_core.models.base import ATModel, CaseId, Sha256Digest, Slug, UtcDatetime
from agenttrust_core.models.config.common import SchemaVersion
from agenttrust_core.models.ids import RunId

SuccessRate = Annotated[float, Field(ge=0, le=1)]
CaseKey = tuple[str, str]


class QuarantineEvidence(ATModel):
    run_id: RunId
    success_rate: SuccessRate


class QuarantineEntry(ATModel):
    agent_config_hash: Sha256Digest
    suite: Slug
    case_id: CaseId
    since: UtcDatetime
    reason: Annotated[str, Field(min_length=1)]
    evidence: Annotated[tuple[QuarantineEvidence, ...], Field(min_length=3, max_length=3)]

    @property
    def case_key(self) -> CaseKey:
        return self.suite, self.case_id

    @property
    def key(self) -> tuple[str, str, str]:
        return self.agent_config_hash, *self.case_key


class QuarantineFile(ATModel):
    version: SchemaVersion
    entries: tuple[QuarantineEntry, ...]

    @model_validator(mode="after")
    def _unique_entries(self) -> Self:
        if len({entry.key for entry in self.entries}) != len(self.entries):
            raise ValueError("quarantine entries must be unique by agent hash, suite, and case")
        return self
