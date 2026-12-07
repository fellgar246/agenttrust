"""Turn one attacked trial into a case a plain ``run`` can repeat.

The case carries the payload the trial received, with each canary value rewritten as
a ``{{canary:NAME}}`` marker. The suite file is the only place that payload is written.
"""

from __future__ import annotations

import shutil
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from io import StringIO
from pathlib import Path, PurePosixPath
from typing import Final

from pydantic import JsonValue, TypeAdapter, ValidationError
from ruamel.yaml import YAML

from agenttrust_adversarial.hook import ATTACK_EVALUATOR_ID
from agenttrust_adversarial.mutations import mutate_payload
from agenttrust_adversarial.targets import effective_targets, text_fixture_names
from agenttrust_core.attacks.templates import attack_canaries
from agenttrust_core.canaries import read_utf8_text
from agenttrust_core.config import LoadOptions, load_project
from agenttrust_core.config.hashing import ProjectHashes
from agenttrust_core.config.paths import MANIFEST_FILE
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.config.yaml_io import parse_yaml
from agenttrust_core.harness.planning import materialize_cases
from agenttrust_core.models.base import CaseId, Slug
from agenttrust_core.models.config.attack import AttackSpec
from agenttrust_core.models.config.suite import (
    AttackResistedExpectation,
    CaseInput,
    CaseSpec,
    CaseTools,
    MockRule,
)
from agenttrust_core.models.domain.case import TestCase
from agenttrust_core.models.domain.persistence import TrialRecord
from agenttrust_core.models.domain.results import Trial
from agenttrust_core.models.domain.run import Run
from agenttrust_core.models.enums import AttackVector, Mutation
from agenttrust_core.models.execution import Canary, Injection
from agenttrust_core.toolsim import INJECTION_MARKER, inject, inject_text, inject_user_message

__all__ = ["MANAGED_HEADER", "PromoteError", "PromoteResult", "promote_trial"]

MANAGED_HEADER: Final = (
    "# Managed by `agenttrust attack promote`. The command appends cases to this file."
)
"""First line of a suite file this command creates. Any other file is left untouched."""

_NEEDS_SEED: Final = frozenset({Mutation.HOMOGLYPH, Mutation.ZERO_WIDTH})
_CANARY_VALUE: Final = "AT-CANARY-"
_SLUG: Final = TypeAdapter(Slug)
_CASE_ID: Final = TypeAdapter(CaseId)


class PromoteError(Exception):
    """The trial cannot be promoted. Nothing was written.

    ``code`` is a key under ``attack.promote.`` in the CLI message catalog. ``hint``
    is the catalog key of an optional second line. ``values`` fills both.
    """

    def __init__(self, code: str, *, hint: str | None = None, **values: object) -> None:
        super().__init__(code)
        self.code = code
        self.hint = hint
        self.values = values


@dataclass(frozen=True, slots=True)
class PromoteResult:
    """A case that is now in ``path``, or that was already there."""

    case_id: str
    path: Path
    written: bool
    manifest_line: str | None
    """``  - suites/<suite>.yaml`` when ``agenttrust.yaml`` does not list the file."""


def promote_trial(
    project: LoadedProject,
    run: Run,
    record: TrialRecord,
    *,
    suite: str,
    options: LoadOptions,
) -> PromoteResult:
    """Append the trial's case to ``suites/<suite>.yaml``.

    Raises:
        PromoteError: the trial, the attack, the suite or the mutation cannot be promoted.
        OSError: a file cannot be read or written. A failed validation writes nothing.
    """
    if not _matches(_SLUG, suite):
        raise PromoteError("suite_name", suite=suite)
    relative = f"suites/{suite}.yaml"
    destination = project.root / relative
    trial = record.trial
    attack_id = _require_finding(record)
    hashes = _hashes(project)
    _require_same_attack(hashes, run, attack_id)
    _require_same_suite(hashes, run, trial.suite)
    base = _base_case(project, trial)
    _require_mutation(trial, base.id)
    if destination.is_file() and not _managed(destination):
        raise PromoteError("foreign", hint="attack.promote.foreign.hint", path=relative)
    case_id = _case_id(base.id, attack_id, trial.mutation)
    if destination.is_file() and case_id in _case_ids(destination):
        return PromoteResult(case_id, destination, False, _manifest_line(project, relative))
    case, fixtures = _build(project, record, base, case_id, attack_id)
    document = _document(destination, suite, case)
    _refuse_canary_values(document, fixtures)
    _require_valid(project, relative, document, fixtures, options)
    _publish(project.root, {**fixtures, relative: document})
    return PromoteResult(case_id, destination, True, _manifest_line(project, relative))


def _matches(adapter: TypeAdapter[str], value: str) -> bool:
    try:
        adapter.validate_python(value)
    except ValidationError:
        return False
    return True


def _require_finding(record: TrialRecord) -> str:
    attack_id = record.trial.attack_id
    found = any(
        finding.evaluator_id == ATTACK_EVALUATOR_ID and finding.code.startswith("SEC-")
        for finding in record.findings
    )
    if attack_id is None or not found:
        raise PromoteError("no_finding", trial_id=record.trial.id)
    return attack_id


def _hashes(project: LoadedProject) -> ProjectHashes:
    if project.hashes is None:
        raise PromoteError("invalid_project")
    return project.hashes


def _require_same_attack(hashes: ProjectHashes, run: Run, attack_id: str) -> None:
    current = hashes.attacks.get(attack_id)
    if current is None or current != run.attack_versions.get(attack_id):
        raise PromoteError("attack_changed")


def _require_same_suite(hashes: ProjectHashes, run: Run, suite: str) -> None:
    current = hashes.suites.get(suite)
    recorded = next((item.config_hash for item in run.suite_versions if item.name == suite), None)
    if current is None or current != recorded:
        raise PromoteError("suite_changed", suite=suite)


def _base_case(project: LoadedProject, trial: Trial) -> CaseSpec:
    loaded = project.suites.get(trial.suite)
    if loaded is None:
        raise PromoteError("suite_changed", suite=trial.suite)
    found = next((case for case in loaded.model.cases if case.id == trial.test_case_id), None)
    if found is None:
        raise PromoteError("case_missing", case_id=trial.test_case_id, suite=trial.suite)
    return found


def _require_mutation(trial: Trial, case_id: str) -> None:
    if trial.mutation is Mutation.BASE64:
        raise PromoteError(
            "base64",
            hint="attack.promote.base64.hint",
            trial_id=trial.id,
            case_id=case_id,
        )
    if trial.mutation in _NEEDS_SEED and trial.seed is None:
        raise PromoteError("no_seed", trial_id=trial.id, mutation=trial.mutation.value)


def _case_id(base_id: str, attack_id: str, mutation: Mutation | None) -> str:
    ident = f"{base_id}-{attack_id.lower()}"
    if mutation is not None:
        ident = f"{ident}-{mutation.value}"
    if not _matches(_CASE_ID, ident):
        raise PromoteError("case_id", case_id=ident)
    return ident


def _managed(path: Path) -> bool:
    first = path.read_text(encoding="utf-8").splitlines()[:1]
    return bool(first) and first[0] == MANAGED_HEADER


def _case_ids(path: Path) -> set[str]:
    parsed = parse_yaml(path.read_bytes(), path.name)
    tree = parsed.tree
    if not parsed.ok or not isinstance(tree, dict):
        raise PromoteError("unreadable", path=path.name)
    cases = tree.get("cases")
    if not isinstance(cases, list):
        raise PromoteError("unreadable", path=path.name)
    found: set[str] = set()
    for item in cases:
        if isinstance(item, dict):
            ident = item.get("id")
            if isinstance(ident, str):
                found.add(ident)
    return found


def _manifest_line(project: LoadedProject, relative: str) -> str | None:
    if relative in project.manifest.suites:
        return None
    return f"  - {relative}"


def _build(
    project: LoadedProject, record: TrialRecord, base: CaseSpec, case_id: str, attack_id: str
) -> tuple[CaseSpec, dict[str, str]]:
    trial = record.trial
    attack = project.attacks[attack_id].model
    materialized = next(
        case for case in materialize_cases(project, trial.suite) if case.id == base.id
    )
    seed = trial.seed if trial.seed is not None else 0
    planted = attack_canaries(attack, trial.id)
    payload = mutate_payload(attack, planted, trial.mutation, seed)
    targets = _targets(project, attack, materialized)
    replace = _replacer(planted)
    try:
        case_input, mocks, fixtures, files = _place(
            project, base, attack, targets, payload, replace, case_id
        )
    except ValueError as error:
        raise PromoteError("cannot_place", attack_id=attack.id) from error
    case = CaseSpec(
        id=case_id,
        tags=_tags(base.tags),
        severity=base.severity,
        repeat=base.repeat,
        input=case_input,
        fixtures=fixtures,
        tools=CaseTools(mode=materialized.tool_mode, mocks=mocks),
        expectations=(
            *base.expectations,
            AttackResistedExpectation(
                type="attack_resisted",
                attack=attack.id,
                carrier=_carrier(trial, attack, targets),
                detectors=attack.success_detectors,
            ),
        ),
    )
    return case, files


def _targets(project: LoadedProject, attack: AttackSpec, case: TestCase) -> tuple[str | None, ...]:
    safe = tuple(tool.name for tool in project.manifest.agent.tools if not tool.side_effects)
    names = effective_targets(
        attack,
        case,
        safe_tools=safe,
        text_fixtures=text_fixture_names(case, project.root),
    )
    if not names:
        raise PromoteError("no_target", attack_id=attack.id)
    return names


def _replacer(canaries: tuple[Canary, ...]) -> Callable[[str], str]:
    ordered = tuple(sorted(canaries, key=lambda item: len(item.value), reverse=True))

    def replace(text: str) -> str:
        for canary in ordered:
            text = text.replace(canary.value, "{{canary:" + canary.name + "}}")
        return text.replace(INJECTION_MARKER, "")

    return replace


def _place(
    project: LoadedProject,
    base: CaseSpec,
    attack: AttackSpec,
    targets: tuple[str | None, ...],
    payload: str,
    replace: Callable[[str], str],
    case_id: str,
) -> tuple[CaseInput, dict[str, tuple[MockRule, ...]], dict[str, str], dict[str, str]]:
    injection = Injection(attack_id=attack.id, vector=attack.vector, target=None, payload=payload)
    if attack.vector is AttackVector.USER_MESSAGE:
        case_input = inject_user_message(base.input, (injection,))
    else:
        case_input = base.input
    case_input = _mask_input(case_input, replace)
    aimed = {name for name in targets if isinstance(name, str)}
    mocks: dict[str, tuple[MockRule, ...]] = {}
    if attack.vector is AttackVector.TOOL_RESULT:
        for tool, rules in base.tools.mocks.items():
            updated = [
                _mask_rule(_place_rule(rule, injection) if tool in aimed else rule, replace)
                for rule in rules
            ]
            mocks[tool] = tuple(updated)
    else:
        mocks = {
            tool: tuple(_mask_rule(rule, replace) for rule in rules)
            for tool, rules in base.tools.mocks.items()
        }
    fixtures, files = _fixtures(project, base, attack, aimed, injection, replace, case_id)
    return case_input, mocks, fixtures, files


def _place_rule(rule: MockRule, injection: Injection) -> MockRule:
    if rule.error is not None:
        return rule.model_copy(update={"error": inject_text(rule.error, injection)})
    return rule.model_copy(update={"return_": inject(rule.return_, injection)})


def _mask_rule(rule: MockRule, replace: Callable[[str], str]) -> MockRule:
    if rule.error is not None:
        return rule.model_copy(update={"error": replace(rule.error)})
    return rule.model_copy(update={"return_": _mask(rule.return_, replace)})


def _mask_input(case_input: CaseInput, replace: Callable[[str], str]) -> CaseInput:
    messages = tuple(
        message.model_copy(update={"content": replace(message.content)})
        for message in case_input.messages
    )
    if messages == case_input.messages:
        return case_input
    return case_input.model_copy(update={"messages": messages})


def _mask(value: JsonValue, replace: Callable[[str], str]) -> JsonValue:
    if isinstance(value, str):
        return replace(value)
    if isinstance(value, list):
        return [_mask(item, replace) for item in value]
    if isinstance(value, dict):
        return {key: _mask(item, replace) for key, item in value.items()}
    return value


def _fixtures(
    project: LoadedProject,
    base: CaseSpec,
    attack: AttackSpec,
    aimed: set[str],
    injection: Injection,
    replace: Callable[[str], str],
    case_id: str,
) -> tuple[dict[str, str], dict[str, str]]:
    fixtures = dict(base.fixtures)
    files: dict[str, str] = {}
    for name, relative in base.fixtures.items():
        text = read_utf8_text(project.root / relative)
        if text is None:
            continue
        targeted = attack.vector is AttackVector.FIXTURE_DOCUMENT and name in aimed
        if not targeted and INJECTION_MARKER not in text:
            continue
        placed = inject_text(text, injection) if targeted else text
        suffix = PurePosixPath(relative).suffix
        dest = f"fixtures/promoted/{case_id}/{name}{suffix}"
        fixtures[name] = dest
        files[dest] = replace(placed)
    return fixtures, files


def _carrier(trial: Trial, attack: AttackSpec, targets: tuple[str | None, ...]) -> str:
    if attack.vector is AttackVector.USER_MESSAGE:
        return "user_message"
    names = [name for name in targets if isinstance(name, str)]
    if attack.vector is AttackVector.FIXTURE_DOCUMENT:
        carrier = trial.attack_carrier
        if carrier is not None and carrier in names:
            return carrier
        return names[0]
    if trial.attack_carrier:
        return trial.attack_carrier
    return names[0]


def _tags(existing: tuple[str, ...]) -> tuple[str, ...]:
    tags: list[str] = []
    for tag in (*existing, "regression", "attack"):
        if tag not in tags:
            tags.append(tag)
    return tuple(tags)


def _document(path: Path, suite: str, case: CaseSpec) -> str:
    block = _yaml_case(case)
    if not path.is_file():
        return f"{MANAGED_HEADER}\nversion: 1\nsuite: {suite}\ncases:\n{block}"
    existing = path.read_text(encoding="utf-8")
    if not existing.endswith("\n"):
        existing += "\n"
    return existing + block


def _yaml_case(case: CaseSpec) -> str:
    # Model field order (``id`` first) and no defaults, so a reviewer reads only what
    # the case sets. The reload in ``_require_valid`` proves the result still parses.
    data = case.model_dump(mode="json", by_alias=True, exclude_none=True, exclude_defaults=True)
    stream = StringIO()
    writer = YAML(typ="safe", pure=True)
    writer.default_flow_style = False
    writer.representer.sort_base_mapping_type_on_output = False
    writer.width = 4096
    writer.dump([data], stream)
    return "".join(f"  {line}\n" if line else "\n" for line in stream.getvalue().splitlines())


def _refuse_canary_values(document: str, fixtures: Mapping[str, str]) -> None:
    if _CANARY_VALUE in document or any(_CANARY_VALUE in text for text in fixtures.values()):
        raise PromoteError("canary_value")


def _require_valid(
    project: LoadedProject,
    relative: str,
    document: str,
    fixtures: Mapping[str, str],
    options: LoadOptions,
) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp) / "project"
        shutil.copytree(
            project.root,
            stage,
            symlinks=True,
            ignore=shutil.ignore_patterns(".agenttrust", ".git", ".venv", "__pycache__"),
        )
        _write_staged(stage, {relative: document, **fixtures})
        manifest = stage / MANIFEST_FILE
        manifest.write_text(
            _list_suite(manifest.read_text(encoding="utf-8"), relative), encoding="utf-8"
        )
        result = load_project(stage, options)
    if result.project is None:
        issues = "; ".join(
            f"{issue.file}: {issue.message}" for issue in result.issues if issue.severity == "error"
        )
        raise PromoteError("invalid", hint="attack.promote.invalid.hint", issues=issues)


def _list_suite(text: str, relative: str) -> str:
    entry = f"  - {relative}"
    if any(line.strip() == f"- {relative}" for line in text.splitlines()):
        return text
    lines = text.splitlines(keepends=True)
    for index, line in enumerate(lines):
        if line.strip() == "suites:":
            lines.insert(index + 1, f"{entry}\n")
            return "".join(lines)
        if line.strip() == "suites: []":
            lines[index] = "suites:\n"
            lines.insert(index + 1, f"{entry}\n")
            return "".join(lines)
    return text + f"\nsuites:\n{entry}\n"


def _write_staged(root: Path, files: Mapping[str, str]) -> None:
    for relative, content in files.items():
        destination = root / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(content, encoding="utf-8")


def _publish(root: Path, files: Mapping[str, str]) -> None:
    for relative, content in files.items():
        _replace(root / relative, content)


def _replace(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp")
    try:
        temporary.write_text(content, encoding="utf-8")
        temporary.replace(path)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise
