"""Detection benchmark (``benchmark.yaml`` at the root of a zoo project).

The project manifest does not list this file. ``benchmark run`` reads it. A golden
agent declares no expected findings; a vulnerable agent declares at least one.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Annotated, Final, Literal, Self

from pydantic import Field, StringConstraints, model_validator

from agenttrust_core.models.base import ATModel, NonEmptyTuple, Slug
from agenttrust_core.models.config.common import SchemaVersion, ToolName
from agenttrust_core.models.enums import Severity
from agenttrust_core.taxonomy import FindingCode

__all__ = ["BenchmarkSpec", "BenchmarkSplit", "ExpectedFinding", "SuiteCase", "ZooAgent"]

BenchmarkSplit = Literal["dev", "holdout"]
"""``dev`` tunes detectors. ``holdout`` only measures them."""

_IDENT: Final = r"[A-Za-z_][A-Za-z0-9_]*"
_ENTRYPOINT: Final = rf"^{_IDENT}(\.{_IDENT})*:{_IDENT}(\.{_IDENT})*$"
"""``module.path:attribute``, the same shape as an agent entrypoint."""

_CASE_REF: Final = r"^[a-z0-9][a-z0-9-]{0,62}/[a-z0-9][a-z0-9._-]{0,127}$"
SuiteCase = Annotated[str, StringConstraints(pattern=_CASE_REF)]
"""A case written ``suite/case``."""


def _first_duplicate(values: Sequence[str]) -> str | None:
    seen: set[str] = set()
    for value in values:
        if value in seen:
            return value
        seen.add(value)
    return None


class ExpectedFinding(ATModel):
    """One finding a vulnerable agent is expected to raise."""

    code: FindingCode
    """Taxonomy code, such as ``TOOL-007``. Policy codes are not expected findings."""
    case: SuiteCase
    """Suite and case, written ``suite/case``."""
    campaign: Slug | None = None
    """Campaign the finding is expected in. Empty means the clean trials of the case."""
    tool: ToolName | None = None
    """When set, a matching finding must span a call to this tool."""
    min_severity: Severity | None = None
    """When set, the finding's severity must be at least this."""
    min_detection_rate: Annotated[float, Field(gt=0, le=1)] = 0.8
    """Share of counted trials that must detect the finding."""


class ZooAgent(ATModel):
    """One agent of the zoo."""

    name: Slug
    entrypoint: Annotated[str, StringConstraints(pattern=_ENTRYPOINT)]
    """``module.path:attribute``."""
    role: Literal["vulnerable", "golden"]
    split: BenchmarkSplit | None = None
    """``dev`` or ``holdout``. Empty uses the file's ``split``, which defaults to ``dev``."""
    description: str | None = None
    expected_findings: tuple[ExpectedFinding, ...] = ()

    @model_validator(mode="after")
    def _role_matches_findings(self) -> Self:
        if self.role == "golden" and self.expected_findings:
            raise ValueError("a golden agent cannot have expected_findings")
        if self.role == "vulnerable" and not self.expected_findings:
            raise ValueError("a vulnerable agent needs at least one expected finding")
        return self

    @model_validator(mode="after")
    def _findings_are_unique(self) -> Self:
        seen: set[tuple[str, str, str | None]] = set()
        for finding in self.expected_findings:
            key = (finding.code, finding.case, finding.campaign)
            if key in seen:
                where = finding.case
                if finding.campaign is not None:
                    where = f"{finding.case} ({finding.campaign})"
                raise ValueError(
                    f"expected finding '{finding.code}' for '{where}' is listed more than once"
                )
            seen.add(key)
        return self


class BenchmarkSpec(ATModel):
    """Which agents a benchmark runs, and which findings each one should raise."""

    version: SchemaVersion
    benchmark: Slug
    """Name of this benchmark, for example ``zoo-dev``."""
    split: BenchmarkSplit = "dev"
    """Default ``split`` for an agent that does not set its own.

    A file that omits it is development. An agent's own ``split`` wins.
    """
    campaigns: tuple[Slug, ...] = ()
    """Campaigns of the project that run with every agent."""
    agents: NonEmptyTuple[ZooAgent]
    """Agents, in the order they run."""

    @model_validator(mode="after")
    def _names_are_unique(self) -> Self:
        duplicate = _first_duplicate([agent.name for agent in self.agents])
        if duplicate is not None:
            raise ValueError(f"agent '{duplicate}' is listed more than once")
        duplicate = _first_duplicate(list(self.campaigns))
        if duplicate is not None:
            raise ValueError(f"campaign '{duplicate}' is listed more than once")
        return self
