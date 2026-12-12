"""The detection benchmark written for a release.

A stored ``BenchmarkResult`` keeps run ids and the clock, which change on every run.
This file keeps the measurement: who was scored, the hold-out and development numbers,
and the expected-finding rows a later comparison pairs on. It has no payloads, tool
arguments, paths, or machine data.
"""

from __future__ import annotations

from typing import Literal, Self

from pydantic import model_validator

from agenttrust_core.models.base import ATModel, Sha256Digest, Slug
from agenttrust_core.models.config.benchmark import BenchmarkSplit
from agenttrust_core.models.domain._common import NonEmptyStr
from agenttrust_core.models.domain.benchmark import (
    CodeCoverage,
    ExpectedOutcome,
    FalsePositives,
    Recall,
    SplitScore,
    UnexpectedFinding,
    ViolationCount,
)
from agenttrust_core.models.enums import SandboxProfile
from agenttrust_core.taxonomy import TAXONOMY

__all__ = ["PublishedAgent", "PublishedBenchmark"]


class PublishedAgent(ATModel):
    """One agent in the published zoo, without the run that produced its trials."""

    agent: Slug
    role: Literal["vulnerable", "golden"]
    split: BenchmarkSplit
    """``holdout`` is the official measurement. ``dev`` is a reference."""


class PublishedBenchmark(ATModel):
    """One published detection benchmark. The file name is ``platform_version``.

    ``recall`` and ``false_positives`` are the hold-out. ``reference`` is development.
    The two are never added. An expected finding is paired with a later release on
    ``(agent, split, case, campaign, code)``. A row in only one file is not counted.
    An agent that moves from dev to hold-out changes that key.
    """

    platform_version: NonEmptyStr
    benchmark: Slug
    project: Slug
    """The zoo project this file scores. One version has one project."""
    sandbox_profile: SandboxProfile
    """Profile of the run. A finished scripted trial does not depend on it."""
    seed: int
    spec_hash: Sha256Digest
    """Digest of ``benchmark.yaml``."""
    split: BenchmarkSplit = "dev"
    """The file's default split. Each agent and finding records its own."""
    agents: tuple[PublishedAgent, ...] = ()
    expected: tuple[ExpectedOutcome, ...] = ()
    recall: Recall
    """Hold-out recall. Official."""
    false_positives: FalsePositives
    """False positives of the hold-out golden agents. Official."""
    reference: SplitScore
    """Development recall and false positives. A reference."""
    unexpected: tuple[UnexpectedFinding, ...] = ()
    violations: tuple[ViolationCount, ...] = ()
    coverage: tuple[CodeCoverage, ...]
    """Every taxonomy code, in catalog order."""

    @model_validator(mode="after")
    def _one_row_per_agent(self) -> Self:
        names = [item.agent for item in self.agents]
        if len(names) != len(set(names)):
            raise ValueError("agents lists a name more than once")
        counts = [item.agent for item in self.violations]
        if len(counts) != len(set(counts)):
            raise ValueError("violations lists an agent more than once")
        return self

    @model_validator(mode="after")
    def _coverage_matches_what_was_measured(self) -> Self:
        if [entry.code for entry in self.coverage] != list(TAXONOMY):
            raise ValueError("coverage must list every taxonomy code in catalog order")
        holdout = {item.code for item in self.expected if item.split == "holdout"}
        dev = {item.code for item in self.expected if item.split == "dev"}
        _recall_lists(self.recall, holdout)
        _recall_lists(self.reference.recall, dev)
        for entry in self.coverage:
            if (entry.holdout == "measured") != (entry.code in holdout):
                raise ValueError("holdout coverage follows the hold-out expected findings")
            if (entry.dev == "measured") != (entry.code in dev):
                raise ValueError("dev coverage follows the development expected findings")
            measured = entry.code in holdout or entry.code in dev
            if (entry.status == "measured") != measured:
                raise ValueError("a code is measured when either split expects it")
        return self


def _recall_lists(recall: Recall, codes: set[str]) -> None:
    if set(recall.by_code) != codes:
        raise ValueError("recall.by_code must list exactly the codes of that split")
    categories = {TAXONOMY[code].category for code in codes}
    if set(recall.by_category) != categories:
        raise ValueError("recall.by_category must list exactly the categories of that split")
