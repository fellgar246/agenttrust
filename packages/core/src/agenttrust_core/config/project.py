"""The loaded project and the options and result of loading it."""

from __future__ import annotations

from collections.abc import Mapping
from enum import StrEnum
from pathlib import Path
from typing import Final, Literal

from pydantic import ConfigDict, Field, PositiveInt, PrivateAttr

from agenttrust_core.config.diagnostics import ConfigIssue, IssueCode, IssueSeverity
from agenttrust_core.config.hashing import ProjectHashes
from agenttrust_core.config.interpolation import ResolveMode, SecretRegistry
from agenttrust_core.config.positions import Position, PositionIndex, YamlPath, format_path
from agenttrust_core.config.yaml_io import YamlLimits
from agenttrust_core.models.base import ATModel, Sha256Digest
from agenttrust_core.models.config import (
    AttackSpec,
    CalibrationLabelsFile,
    CampaignSpec,
    GateFile,
    PolicySetFile,
    ProjectManifest,
    RubricFile,
    SuiteFile,
)
from agenttrust_core.models.config.quarantine import QuarantineFile
from agenttrust_core.models.domain import VariableUse

__all__ = [
    "FILE_MODELS",
    "FileKind",
    "LoadOptions",
    "LoadResult",
    "LoadedFile",
    "LoadedProject",
    "selected_attack_ids",
]


class FileKind(StrEnum):
    MANIFEST = "manifest"
    SUITE = "suite"
    ATTACK = "attack"
    CAMPAIGN = "campaign"
    POLICY = "policy"
    GATE = "gate"
    QUARANTINE = "quarantine"
    RUBRIC = "rubric"
    CALIBRATION = "calibration"


FILE_MODELS: Final[Mapping[FileKind, type[ATModel]]] = {
    FileKind.MANIFEST: ProjectManifest,
    FileKind.SUITE: SuiteFile,
    FileKind.ATTACK: AttackSpec,
    FileKind.CAMPAIGN: CampaignSpec,
    FileKind.POLICY: PolicySetFile,
    FileKind.GATE: GateFile,
    FileKind.QUARANTINE: QuarantineFile,
    FileKind.RUBRIC: RubricFile,
    FileKind.CALIBRATION: CalibrationLabelsFile,
}


class LoadedFile[T: ATModel](ATModel):
    path: str
    """Relative to the project root."""
    sha256: Sha256Digest
    """Digest of the raw bytes, before interpolation."""
    model: T


class LoadOptions(ATModel):
    resolve: ResolveMode = ResolveMode.STRICT
    environ: Mapping[str, str] | None = None
    """Variables for ``${…}``; ``None`` uses ``os.environ``."""
    dotenv: bool = True
    """Also look up variables in ``<project root>/.env``, after ``environ``."""
    allow_missing_quarantine: bool = False
    """Allow the update command to create the listed quarantine file."""
    max_file_bytes: PositiveInt = 5_000_000
    max_depth: PositiveInt = 64
    max_alias_expansions: PositiveInt = 1_000
    max_nodes: PositiveInt = 1_000_000
    max_issues: PositiveInt = 200
    """Issues beyond this number are dropped and replaced by a single note."""
    builtin_attacks: Mapping[str, LoadedFile[AttackSpec]] = Field(default_factory=dict)
    """Attacks shipped with the attack package, keyed by id.

    Empty unless the caller passes them. The core does not import that package.
    These files are not read from the project root and are not part of ``files``.
    """

    @property
    def limits(self) -> YamlLimits:
        return YamlLimits(
            max_file_bytes=self.max_file_bytes,
            max_depth=self.max_depth,
            max_alias_expansions=self.max_alias_expansions,
            max_nodes=self.max_nodes,
        )


class LoadedProject(ATModel):
    """A valid project: the manifest and every file it uses, indexed by name or id."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    root: Path
    manifest: ProjectManifest
    suites: Mapping[str, LoadedFile[SuiteFile]]
    """By suite name."""
    campaigns: Mapping[str, LoadedFile[CampaignSpec]]
    attacks: Mapping[str, LoadedFile[AttackSpec]]
    """By attack id."""
    policy_sets: Mapping[str, LoadedFile[PolicySetFile]]
    gates: Mapping[str, LoadedFile[GateFile]]
    quarantine: LoadedFile[QuarantineFile] | None = None
    rubrics: Mapping[str, LoadedFile[RubricFile]] = Field(default_factory=dict)
    """By path relative to the root, as ``llm_judge`` expectations name them."""
    calibrations: Mapping[str, LoadedFile[CalibrationLabelsFile]] = Field(default_factory=dict)
    """Label datasets, by path relative to the root."""
    files: Mapping[str, Sha256Digest]
    """Every loaded YAML file (manifest included) and the digest of its raw bytes."""
    variables: tuple[VariableUse, ...] = ()
    """Variables used by the manifest; secret values are never included."""
    hashes: ProjectHashes | None = None
    """``config_hash`` of the agent, suites, policy sets and gates; set by ``load_project``."""
    builtin_attack_ids: frozenset[str] = frozenset()
    """Attack ids that came from the package library, not from ``attack-library/``."""

    _positions: dict[str, PositionIndex] = PrivateAttr(default_factory=dict)
    _secrets: SecretRegistry = PrivateAttr(default_factory=SecretRegistry)

    @property
    def secrets(self) -> SecretRegistry:
        """Secret values resolved from variables, for exact-value redaction."""
        return self._secrets

    def locate(
        self, file: str, path: YamlPath, kind: Literal["key", "value"] = "value"
    ) -> Position | None:
        """Where a field of a loaded file is written; the closest ancestor if it is not."""
        positions = self._positions.get(file)
        if positions is None:
            return None
        found = positions.nearest(path, kind)
        return found[1] if found else None

    def issue(
        self,
        code: IssueCode | str,
        file: str,
        path: YamlPath,
        message: str,
        *,
        suggestion: str | None = None,
        severity: IssueSeverity = "error",
        kind: Literal["key", "value"] = "value",
    ) -> ConfigIssue:
        """A ``ConfigIssue`` located at a field of a loaded file (for semantic checks)."""
        at = self.locate(file, path, kind)
        return ConfigIssue(
            code=code,
            severity=severity,
            file=file,
            line=at.line if at else None,
            column=at.column if at else None,
            path=format_path(path),
            message=message,
            suggestion=suggestion,
        )


class LoadResult(ATModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)

    project: LoadedProject | None
    """``None`` when there are errors (or, in ``lenient`` mode, when a required field
    depends on an unset variable)."""
    issues: tuple[ConfigIssue, ...] = ()
    files: tuple[str, ...] = ()
    """Every YAML file that was read, relative to the project root."""

    @property
    def ok(self) -> bool:
        """No issue has severity ``error``; warnings are allowed."""
        return not any(issue.severity == "error" for issue in self.issues)


def selected_attack_ids(spec: CampaignSpec, project: LoadedProject) -> tuple[str, ...]:
    """Ids of the attacks ``spec`` runs, in id order.

    A project attack follows ``AttackSelector.selects``. A built-in attack is
    included only when ``builtin`` is true: the whole library when the selector
    names neither tags nor ids, and the same tags and ids otherwise.
    ``exclude_tags`` removes attacks from both sources.
    """
    selector = spec.attacks
    whole_library = selector.builtin and not selector.include_tags and not selector.ids
    chosen: list[str] = []
    for attack_id, loaded in project.attacks.items():
        builtin = attack_id in project.builtin_attack_ids
        if builtin and not selector.builtin:
            continue
        tags = loaded.model.tags
        if builtin and whole_library:
            if set(tags).isdisjoint(selector.exclude_tags):
                chosen.append(attack_id)
            continue
        if selector.selects(attack_id, tags):
            chosen.append(attack_id)
    return tuple(sorted(chosen))
