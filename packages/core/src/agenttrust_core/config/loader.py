"""Load a whole project: discover, parse, interpolate, validate and cross-check its files.

User mistakes never raise: every problem in every file is returned as a ``ConfigIssue``
in a single pass. Only environment problems raise (no project root, unreadable files).
"""

from __future__ import annotations

import hashlib
import os
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from pydantic import TypeAdapter, ValidationError

from agenttrust_core.config.diagnostics import (
    ConfigIssue,
    IssueCode,
    sort_issues,
    validate_tree,
)
from agenttrust_core.config.dotenv import DOTENV_FILE, DotEnv, read_dotenv
from agenttrust_core.config.hashing import HashKind, ProjectHashes, config_hash, file_digest
from agenttrust_core.config.interpolation import (
    ResolveMode,
    SecretRegistry,
    find_literal_secrets,
    interpolate,
)
from agenttrust_core.config.paths import (
    ATTACK_LIBRARY_DIR,
    MANIFEST_FILE,
    check_project_path,
    find_project_root,
)
from agenttrust_core.config.positions import PositionIndex, YamlPath, format_path
from agenttrust_core.config.project import (
    FILE_MODELS,
    FileKind,
    LoadedFile,
    LoadedProject,
    LoadOptions,
    LoadResult,
    selected_attack_ids,
)
from agenttrust_core.config.semantic import core_checks, registered_semantic_checks
from agenttrust_core.config.yaml_io import parse_yaml, read_limited
from agenttrust_core.errors import ConfigValidationError, ProjectNotFoundError
from agenttrust_core.models.base import ATModel, RelPath, Sha256Digest
from agenttrust_core.models.config import (
    AttackSpec,
    CalibrationLabelsFile,
    CampaignSpec,
    GateFile,
    LlmJudgeExpectation,
    PolicySetFile,
    ProjectManifest,
    RubricFile,
    SuiteFile,
)
from agenttrust_core.models.config.quarantine import QuarantineFile
from agenttrust_core.models.config.rubric import RUBRIC_SUFFIXES
from agenttrust_core.models.domain import VariableUse

__all__ = [
    "SUPPORTED_VERSION",
    "agent_secret_refs",
    "load_file",
    "load_project",
    "load_project_or_raise",
    "project_hashes",
]

SUPPORTED_VERSION: Final = 1
_DEFAULT_OPTIONS: Final = LoadOptions()
_REL_PATH: Final = TypeAdapter(RelPath)

# Manifest list → kind of the files it names, in loading order.
_LISTS: Final = (
    ("suites", FileKind.SUITE),
    ("campaigns", FileKind.CAMPAIGN),
    ("policies", FileKind.POLICY),
    ("gates", FileKind.GATE),
)
# Field that names each kind of file in the project index.
_NAME_FIELDS: Final = {
    FileKind.SUITE: "suite",
    FileKind.CAMPAIGN: "campaign",
    FileKind.ATTACK: "id",
    FileKind.POLICY: "policy_set",
    FileKind.GATE: "gate",
}


@dataclass(slots=True)
class _File:
    """One file as read, with whatever could be built from it."""

    path: str
    kind: FileKind
    sha256: str = ""
    positions: PositionIndex = field(default_factory=PositionIndex)
    model: ATModel | None = None
    tree: Any = None
    issues: list[ConfigIssue] = field(default_factory=list)
    variables: tuple[VariableUse, ...] = ()
    secrets: SecretRegistry = field(default_factory=SecretRegistry)
    sources: Mapping[YamlPath, str] = field(default_factory=dict)
    """Manifest values that came from variables, as written (``${NAME}``)."""


# ---------------------------------------------------------------- single files


def _version_issues(tree: Any, file: str, positions: PositionIndex) -> list[ConfigIssue]:
    if not isinstance(tree, dict):
        return []  # the model reports the wrong shape

    def issue(message: str, path: YamlPath, suggestion: str) -> ConfigIssue:
        at = positions.locate(path)
        return ConfigIssue(
            code=IssueCode.UNSUPPORTED_VERSION,
            severity="error",
            file=file,
            line=at.line if at else None,
            column=at.column if at else None,
            path=format_path(path),
            message=message,
            suggestion=suggestion,
        )

    if "version" not in tree:
        return [issue("missing 'version'", (), "add 'version: 1' at the top of the file")]
    version = tree["version"]
    if isinstance(version, bool) or not isinstance(version, int):
        return [issue("'version' must be an integer", ("version",), "use 'version: 1'")]
    if version > SUPPORTED_VERSION:
        return [
            issue(
                f"file version {version} is newer than this AgentTrust supports "
                f"({SUPPORTED_VERSION})",
                ("version",),
                "upgrade AgentTrust to read this file",
            )
        ]
    if version < SUPPORTED_VERSION:
        return [
            issue(
                f"file version {version} is older than the supported version ({SUPPORTED_VERSION})",
                ("version",),
                "run 'agenttrust migrate' to update the file",
            )
        ]
    return []


def _without(tree: Any, paths: Iterable[YamlPath]) -> Any:
    """A copy of ``tree`` without the mapping keys at ``paths`` (so defaults apply)."""
    removable = {path for path in paths if path and isinstance(path[-1], str)}

    def walk(node: Any, path: YamlPath) -> Any:
        if isinstance(node, dict):
            return {
                key: walk(value, (*path, key))
                for key, value in node.items()
                if (*path, key) not in removable
            }
        if isinstance(node, list):
            return [walk(item, (*path, index)) for index, item in enumerate(node)]
        return node

    return walk(tree, ())


def _read(root: Path, relative: str, kind: FileKind, options: LoadOptions) -> _File:
    loaded = _File(relative, kind)
    data = read_limited(root / relative, options.max_file_bytes)
    loaded.sha256 = "sha256:" + hashlib.sha256(data).hexdigest()
    parsed = parse_yaml(data, relative, options.limits)
    loaded.positions = parsed.positions
    if not parsed.ok:
        loaded.issues.extend(parsed.issues)
        return loaded
    version_issues = _version_issues(parsed.tree, relative, parsed.positions)
    if version_issues:
        loaded.issues.extend(version_issues)
        return loaded

    tree: Any = parsed.tree
    sources: Mapping[YamlPath, str] = {}
    unresolved: frozenset[YamlPath] = frozenset()
    if kind is FileKind.MANIFEST:
        environ = os.environ if options.environ is None else options.environ
        dotenv = (
            read_dotenv(root / DOTENV_FILE, max_bytes=options.max_file_bytes)
            if options.dotenv
            else DotEnv()
        )
        result = interpolate(
            tree,
            file=relative,
            positions=parsed.positions,
            environ=environ,
            dotenv=dotenv.values,
            mode=options.resolve,
        )
        tree, sources, unresolved = result.tree, result.sources, result.unresolved
        loaded.variables, loaded.secrets = result.variables, result.secrets
        loaded.sources = sources
        loaded.issues.extend(dotenv.issues)
        loaded.issues.extend(result.issues)
        loaded.issues.extend(
            find_literal_secrets(
                parsed.tree, file=relative, positions=parsed.positions, secrets=result.secrets
            )
        )
    loaded.tree = tree

    model_type = FILE_MODELS[kind]
    model, issues = validate_tree(
        model_type, tree, file=relative, positions=parsed.positions, sources=sources
    )
    if unresolved and options.resolve is ResolveMode.LENIENT:
        # Problems caused by unset variables are warnings, like the unset variable itself.
        shown = {format_path(path) for path in unresolved}
        issues = [
            issue.model_copy(update={"severity": "warning"})
            if issue.severity == "error" and issue.path in shown
            else issue
            for issue in issues
        ]
        if model is None and not any(issue.severity == "error" for issue in issues):
            model, _ = validate_tree(
                model_type, _without(tree, unresolved), file=relative, positions=parsed.positions
            )
    loaded.model = model
    loaded.issues.extend(issues)
    return loaded


def load_file(
    path: Path, kind: FileKind, *, root: Path, options: LoadOptions = _DEFAULT_OPTIONS
) -> tuple[ATModel | None, tuple[ConfigIssue, ...]]:
    """Load one file on its own: no cross-file rules. ``path`` may be relative to ``root``.

    Raises ``OSError`` if the file cannot be read.
    """
    root = root.resolve()
    absolute = path if path.is_absolute() else root / path
    relative = absolute.resolve().relative_to(root).as_posix()
    loaded = _read(root, relative, kind, options)
    return loaded.model, tuple(sort_issues(loaded.issues))


# ---------------------------------------------------------------- project


def _listed_paths(manifest: _File, list_name: str) -> list[tuple[int, str]]:
    """Valid relative paths of a manifest list, taken from the tree.

    The tree is used (not the model) so that files are still checked when the manifest
    has unrelated errors. Invalid entries are already reported by model validation.
    """
    entries = manifest.tree.get(list_name) if isinstance(manifest.tree, dict) else None
    if not isinstance(entries, list):
        return []
    valid: list[tuple[int, str]] = []
    for index, entry in enumerate(entries):
        try:
            valid.append((index, _REL_PATH.validate_python(entry)))
        except ValidationError:
            continue
    return valid


def _path_issue(
    manifest: _File, root: Path, path: YamlPath, relative: str, shown: str
) -> ConfigIssue | None:
    check = check_project_path(root, relative)
    if check.problem is None:
        return None
    at = manifest.positions.locate(path)
    code = IssueCode.FILE_NOT_FOUND
    suggestion = None
    if check.problem == "outside":
        code, message = IssueCode.PATH_OUTSIDE_ROOT, f"'{shown}' points outside the project root"
    elif check.problem == "not_a_file":
        message = f"'{shown}' is not a file"
    else:
        message = f"file '{shown}' does not exist"
        suggestion = f"did you mean '{check.suggestion}'?" if check.suggestion else None
    return ConfigIssue(
        code=code,
        severity="error",
        file=manifest.path,
        line=at.line if at else None,
        column=at.column if at else None,
        path=format_path(path),
        message=message,
        suggestion=suggestion,
    )


def _attack_files(root: Path) -> list[str]:
    library = root / ATTACK_LIBRARY_DIR
    if not library.is_dir():
        return []
    found = [*library.rglob("*.yaml"), *library.rglob("*.yml")]
    return sorted(path.relative_to(root).as_posix() for path in found if path.is_file())


def _index(files: list[_File], kind: FileKind) -> tuple[dict[str, _File], list[ConfigIssue]]:
    """Files of one kind by name or id; a repeated name is ``CFG-009``."""
    by_name: dict[str, _File] = {}
    issues: list[ConfigIssue] = []
    field_name = _NAME_FIELDS[kind]
    for loaded in files:
        if loaded.model is None:
            continue
        name = getattr(loaded.model, field_name)
        if name in by_name:
            first = by_name[name]
            first_at = first.positions.locate((field_name,))
            at = loaded.positions.locate((field_name,))
            where = f"{first.path}:{first_at.line}" if first_at else first.path
            issues.append(
                ConfigIssue(
                    code=IssueCode.DUPLICATE_ID,
                    severity="error",
                    file=loaded.path,
                    line=at.line if at else None,
                    column=at.column if at else None,
                    path=field_name,
                    message=f"{kind.value} '{name}' is defined more than once",
                    suggestion=f"first defined in {where}",
                )
            )
            continue
        by_name[name] = loaded
    return by_name, issues


def _loaded_files[M: ATModel](
    by_name: Mapping[str, _File], model: type[M]
) -> dict[str, LoadedFile[M]]:
    loaded: dict[str, LoadedFile[M]] = {}
    for name, file in by_name.items():
        assert isinstance(file.model, model)  # noqa: S101 - only valid files are indexed
        loaded[name] = LoadedFile[model](  # type: ignore[valid-type]
            path=file.path, sha256=file.sha256, model=file.model
        )
    return loaded


def _rubric_paths(suites: Iterable[_File]) -> list[str]:
    """The rubric files the valid suites' ``llm_judge`` expectations name, in order."""
    found: list[str] = []
    for loaded in suites:
        if not isinstance(loaded.model, SuiteFile):
            continue
        for case in loaded.model.cases:
            for expectation in case.expectations:
                if isinstance(expectation, LlmJudgeExpectation) and expectation.rubric not in found:
                    found.append(expectation.rubric)
    return found


def _rubrics(root: Path, suites: Iterable[_File], options: LoadOptions) -> list[_File]:
    """Read each named rubric that exists and is YAML; the semantic checks report others."""
    return [
        _read(root, relative, FileKind.RUBRIC, options)
        for relative in _rubric_paths(suites)
        if relative.endswith(RUBRIC_SUFFIXES) and check_project_path(root, relative).problem is None
    ]


def _label_files(root: Path) -> list[str]:
    """``calibrations/**/labels.yaml``, relative to the project root."""
    folder = root / "calibrations"
    if not folder.is_dir():
        return []
    return sorted(
        path.relative_to(root).as_posix() for path in folder.rglob("labels.yaml") if path.is_file()
    )


def _label_rubrics(labels: Iterable[_File]) -> list[str]:
    """Rubric paths named by label files that parsed, in order."""
    found: list[str] = []
    for loaded in labels:
        if not isinstance(loaded.model, CalibrationLabelsFile):
            continue
        if loaded.model.rubric not in found:
            found.append(loaded.model.rubric)
    return found


def _cap(issues: list[ConfigIssue], limit: int) -> list[ConfigIssue]:
    ordered = sort_issues(issues)
    if len(ordered) <= limit:
        return ordered
    dropped = len(ordered) - limit
    return [
        *ordered[:limit],
        ConfigIssue(
            code=IssueCode.LIMIT_EXCEEDED,
            severity="info",
            file=MANIFEST_FILE,
            message=f"{dropped} more issue(s) not shown (max_issues = {limit})",
            suggestion="fix the issues above and validate again",
        ),
    ]


def load_project(root: Path | None = None, options: LoadOptions = _DEFAULT_OPTIONS) -> LoadResult:
    """Load and validate the project at ``root`` (default: found from the current directory).

    Raises ``ProjectNotFoundError`` when there is no ``agenttrust.yaml`` and ``OSError``
    when a file cannot be read; every configuration problem is returned as an issue.
    """
    root = find_project_root(Path.cwd()) if root is None else root.resolve()
    if not (root / MANIFEST_FILE).is_file():
        raise ProjectNotFoundError(f"no {MANIFEST_FILE} in {root}")

    manifest = _read(root, MANIFEST_FILE, FileKind.MANIFEST, options)
    issues = list(manifest.issues)
    files: dict[FileKind, list[_File]] = {kind: [] for _, kind in _LISTS}
    for list_name, kind in _LISTS:
        for index, relative in _listed_paths(manifest, list_name):
            path: YamlPath = (list_name, index)
            shown = manifest.sources.get(path, relative)
            problem = _path_issue(manifest, root, path, relative, shown)
            if problem is not None:
                issues.append(problem)
                continue
            loaded = _read(root, relative, kind, options)
            files[kind].append(loaded)
            issues.extend(loaded.issues)
    quarantine = _read_quarantine(root, manifest, options, issues)
    files[FileKind.ATTACK] = [
        _read(root, relative, FileKind.ATTACK, options) for relative in _attack_files(root)
    ]
    for loaded in files[FileKind.ATTACK]:
        issues.extend(loaded.issues)
    rubrics = _rubrics(root, files[FileKind.SUITE], options)
    for loaded in rubrics:
        issues.extend(loaded.issues)
    labels = [
        _read(root, relative, FileKind.CALIBRATION, options) for relative in _label_files(root)
    ]
    for loaded in labels:
        issues.extend(loaded.issues)
    known_rubrics = {loaded.path for loaded in rubrics}
    for relative in _label_rubrics(labels):
        if relative in known_rubrics or not relative.endswith(RUBRIC_SUFFIXES):
            continue
        if check_project_path(root, relative).problem is not None:
            continue
        loaded = _read(root, relative, FileKind.RUBRIC, options)
        rubrics.append(loaded)
        known_rubrics.add(relative)
        issues.extend(loaded.issues)

    indexes: dict[FileKind, dict[str, _File]] = {}
    for kind, kind_files in files.items():
        indexes[kind], duplicates = _index(kind_files, kind)
        issues.extend(duplicates)

    project: LoadedProject | None = None
    if manifest.model is not None and not any(i.severity == "error" for i in issues):
        project = _with_builtin(
            _build_project(root, manifest, files, indexes, rubrics, labels, quarantine), options
        )
        issues.extend(core_checks(project))
        for check in registered_semantic_checks():
            issues.extend(check(project))
        if any(issue.severity == "error" for issue in issues):
            project = None
        else:
            project = project.model_copy(update={"hashes": project_hashes(project)})
    read = [
        manifest.path,
        *(loaded.path for kind_files in files.values() for loaded in kind_files),
        *(loaded.path for loaded in rubrics),
        *(loaded.path for loaded in labels),
        *([quarantine.path] if quarantine else []),
    ]
    return LoadResult(
        project=project, issues=tuple(_cap(issues, options.max_issues)), files=tuple(read)
    )


def _read_quarantine(
    root: Path, manifest: _File, options: LoadOptions, issues: list[ConfigIssue]
) -> _File | None:
    if not isinstance(manifest.model, ProjectManifest) or manifest.model.quarantine is None:
        return None
    relative = manifest.model.quarantine
    shown = manifest.sources.get(("quarantine",), relative)
    problem = _path_issue(manifest, root, ("quarantine",), relative, shown)
    if problem is not None:
        if not (
            options.allow_missing_quarantine
            and check_project_path(root, relative).problem == "missing"
        ):
            issues.append(problem)
        return None
    loaded = _read(root, relative, FileKind.QUARANTINE, options)
    issues.extend(loaded.issues)
    return loaded


def _build_project(
    root: Path,
    manifest: _File,
    files: Mapping[FileKind, list[_File]],
    indexes: Mapping[FileKind, dict[str, _File]],
    rubrics: Sequence[_File] = (),
    labels: Sequence[_File] = (),
    quarantine: _File | None = None,
) -> LoadedProject:
    assert isinstance(manifest.model, ProjectManifest)  # noqa: S101
    all_files = [
        manifest,
        *(loaded for kind_files in files.values() for loaded in kind_files),
        *rubrics,
        *labels,
        *([quarantine] if quarantine else []),
    ]
    project = LoadedProject(
        root=root,
        manifest=manifest.model,
        suites=_loaded_files(indexes[FileKind.SUITE], SuiteFile),
        campaigns=_loaded_files(indexes[FileKind.CAMPAIGN], CampaignSpec),
        attacks=_loaded_files(indexes[FileKind.ATTACK], AttackSpec),
        policy_sets=_loaded_files(indexes[FileKind.POLICY], PolicySetFile),
        gates=_loaded_files(indexes[FileKind.GATE], GateFile),
        quarantine=(
            LoadedFile(path=quarantine.path, sha256=quarantine.sha256, model=quarantine.model)
            if quarantine is not None and isinstance(quarantine.model, QuarantineFile)
            else None
        ),
        rubrics=_loaded_files(
            {loaded.path: loaded for loaded in rubrics if loaded.model is not None}, RubricFile
        ),
        calibrations=_loaded_files(
            {loaded.path: loaded for loaded in labels if loaded.model is not None},
            CalibrationLabelsFile,
        ),
        files={loaded.path: loaded.sha256 for loaded in all_files},
        variables=manifest.variables,
    )
    project._positions.update({loaded.path: loaded.positions for loaded in all_files})
    project._secrets = manifest.secrets
    return project


def _with_builtin(project: LoadedProject, options: LoadOptions) -> LoadedProject:
    """Add the package library. Those files stay out of the config snapshot."""
    attacks = dict(project.attacks)
    present: list[str] = []
    for attack_id, loaded in options.builtin_attacks.items():
        if attack_id in attacks:
            continue
        attacks[attack_id] = loaded
        present.append(attack_id)
    if not present:
        return project
    return project.model_copy(update={"attacks": attacks, "builtin_attack_ids": frozenset(present)})


def _suite_files(project: LoadedProject, suite: SuiteFile) -> dict[str, str]:
    """Digests of the fixtures and rubrics a suite references."""
    paths = {relative for case in suite.cases for relative in case.fixtures.values()}
    paths.update(
        expectation.rubric
        for case in suite.cases
        for expectation in case.expectations
        if isinstance(expectation, LlmJudgeExpectation)
    )
    return {relative: file_digest(project.root / relative) for relative in sorted(paths)}


def agent_secret_refs(variables: Iterable[VariableUse]) -> dict[str, str]:
    """Agent fields that came from secret variables → ``${secret:NAME}``.

    Paths are relative to ``agent`` (``model.params.api_key``), as ``substitute_fields``
    and ``config_hash`` expect them.
    """
    names: dict[str, list[str]] = {}
    for use in variables:
        if use.secret and use.path.startswith("agent."):
            names.setdefault(use.path.removeprefix("agent."), []).append(use.name)
    return {path: "".join(f"${{secret:{name}}}" for name in found) for path, found in names.items()}


def project_hashes(project: LoadedProject) -> ProjectHashes:
    """``config_hash`` of every versioned part of a valid project."""
    attacks = {
        attack_id: config_hash(HashKind.ATTACK, loaded.model)
        for attack_id, loaded in project.attacks.items()
    }
    return ProjectHashes(
        agent=config_hash(
            HashKind.AGENT,
            project.manifest.agent,
            secret_refs=agent_secret_refs(project.variables),
        ),
        suites={
            name: config_hash(
                HashKind.SUITE, loaded.model, file_digests=_suite_files(project, loaded.model)
            )
            for name, loaded in project.suites.items()
        },
        policy_sets={
            name: config_hash(HashKind.POLICY_SET, loaded.model)
            for name, loaded in project.policy_sets.items()
        },
        gates={
            name: config_hash(HashKind.GATE, loaded.model) for name, loaded in project.gates.items()
        },
        campaigns={
            name: config_hash(
                HashKind.CAMPAIGN,
                loaded.model,
                parts=_selected_attacks(loaded.model, project, attacks),
            )
            for name, loaded in project.campaigns.items()
        },
        attacks=attacks,
    )


def _selected_attacks(
    spec: CampaignSpec,
    project: LoadedProject,
    attacks: Mapping[str, Sha256Digest],
) -> tuple[dict[str, str], ...]:
    """Attacks ``spec`` selects, as ``id`` and ``config_hash``, in id order.

    A built-in attack can later add its package version beside ``config_hash``.
    """
    chosen = selected_attack_ids(spec, project)
    return tuple({"config_hash": attacks[attack_id], "id": attack_id} for attack_id in chosen)


def load_project_or_raise(
    root: Path | None = None, options: LoadOptions = _DEFAULT_OPTIONS
) -> LoadedProject:
    """Like ``load_project``, but raises ``ConfigValidationError`` when there are errors."""
    result = load_project(root, options)
    if result.project is None:
        errors = [issue for issue in result.issues if issue.severity == "error"]
        raise ConfigValidationError(errors or result.issues)
    return result.project
