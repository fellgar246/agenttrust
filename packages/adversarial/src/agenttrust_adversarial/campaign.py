"""Campaign plans: base cases crossed with the attacks a campaign selects."""

from __future__ import annotations

import hashlib
import secrets
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import cast

from ulid import ULID

from agenttrust_adversarial.targets import effective_targets, text_fixture_names
from agenttrust_core.config.diagnostics import suggest
from agenttrust_core.config.project import LoadedProject, selected_attack_ids
from agenttrust_core.errors import EmptyPlanError, HarnessError
from agenttrust_core.harness.environment import GitInfo
from agenttrust_core.harness.planning import (
    MAX_SEED,
    SEED_PREFIX,
    CaseFilter,
    PlannedTrial,
    RunPlan,
    agent_version,
    check_filter,
    materialize_cases,
    plan_run,
    suite_versions,
)
from agenttrust_core.models.config.attack import SUPPORTED_ATTACK_VECTORS, AttackSpec
from agenttrust_core.models.config.campaign import CampaignSpec
from agenttrust_core.models.domain import TestCase
from agenttrust_core.models.enums import AttackVector, Mutation
from agenttrust_core.models.execution import Injection
from agenttrust_core.models.ids import new_id
from agenttrust_core.toolsim import INJECTION_MARKER, inject

__all__ = [
    "CampaignPlan",
    "EmptyCampaignError",
    "SkippedAttack",
    "UnknownCampaignError",
    "campaign_notes",
    "plan_with_campaigns",
]

_PROBE = "payload"


class UnknownCampaignError(HarnessError):
    """``--campaign`` names a campaign the project does not have."""

    code = "harness.unknown_campaign"


class EmptyCampaignError(HarnessError):
    """A requested campaign produced no attacked trial."""

    code = "harness.empty_campaign"


@dataclass(frozen=True, slots=True)
class SkippedAttack:
    """An attack, or one of its pairs, that the plan left out."""

    campaign: str
    attack_id: str
    reason: str


@dataclass(frozen=True, slots=True)
class CampaignPlan:
    """The run to execute and what the plan left out of it."""

    plan: RunPlan
    skipped: tuple[SkippedAttack, ...]
    notes: tuple[str, ...] = ()
    """Extra lines for the run summary."""


def campaign_notes(plan: CampaignPlan) -> tuple[str, ...]:
    """Lines for the run summary: plan notes, then each attack the plan left out."""
    omitted = tuple(
        f"attack {item.attack_id} ({item.campaign}): {item.reason}" for item in plan.skipped
    )
    return plan.notes + omitted


def plan_with_campaigns(
    project: LoadedProject,
    campaigns: Sequence[str],
    *,
    include_suites: bool = True,
    filter: CaseFilter | None = None,
    seed: int | None = None,
    git: GitInfo | None = None,
    now: datetime | None = None,
    safe_tools: Collection[str] = (),
    run_id: str | None = None,
    attempts: Mapping[tuple[str, str], Sequence[int]] | None = None,
) -> CampaignPlan:
    """Clean trials, when requested, then each campaign's applicable pairs.

    Attacked trial ids and seeds depend only on a seed, the campaign, the case, the
    attack, the attempt, and the mutation when it is not ``none``. That seed is
    ``seed`` when given, else the campaign's own ``seed``, else the run's. The clean
    trials plan as they would without a campaign, so a campaign's seed does not change
    them. The same seed plans the same trials.

    Raises:
        UnknownCampaignError: a name is not a campaign of the project.
        InvalidFilterError: a filter names a suite or case the project does not have.
        EmptyCampaignError: a requested campaign produces no attacked trial.
        EmptyPlanError: suites were requested, no case matches, and no campaign was.
        ValueError: the seed is outside the range a run can store.
    """
    selection = filter or CaseFilter()
    requested = tuple(dict.fromkeys(campaigns))
    _unknown(project, requested)
    cases = {suite: materialize_cases(project, suite) for suite in project.suites}
    check_filter(selection, cases)

    declared = [project.campaigns[name].model.seed for name in requested]
    for value in (seed, *declared):
        if value is not None and not 0 <= value <= MAX_SEED:
            raise ValueError(f"the run seed must be between 0 and {MAX_SEED}")

    # A campaign's seed never reaches the clean trials: they plan as a run without it.
    base = _base_plan(project, include_suites, selection, seed, git, now, run_id, attempts)
    if base is not None:
        run_seed: int | None = base.seed
    else:
        run_seed = seed if seed is not None else _declared_seed(project, requested)
    if run_seed is None:
        run_seed = secrets.randbits(63)
    run_id = base.run_id if base is not None else (run_id or new_id("run"))

    attacked: list[PlannedTrial] = []
    skipped: list[SkippedAttack] = []
    failed: list[str] = []
    for name in requested:
        campaign = project.campaigns[name].model
        planned, omitted = _expand(
            campaign,
            cases,
            selection,
            _attack_seed(seed, campaign, run_seed),
            run_id,
            project,
            safe_tools,
            attempts,
        )
        if not planned:
            failed.append(name)
        attacked.extend(planned)
        skipped.extend(omitted)
    if failed:
        raise EmptyCampaignError(_empty(selection, skipped, (), failed))

    trials = (*(base.trials if base is not None else ()), *attacked)
    if not trials:
        raise EmptyPlanError(f"no test case matches the filters ({selection.describe()})")
    present = {trial.suite for trial in trials}
    versions = tuple(item for item in suite_versions(project, now=now) if item.name in present)
    agent = base.agent_version if base is not None else agent_version(project, git=git, now=now)
    return CampaignPlan(
        RunPlan(
            run_id=run_id,
            seed=run_seed,
            agent_version=agent,
            suites=versions,
            trials=trials,
        ),
        tuple(skipped),
        (),
    )


def _unknown(project: LoadedProject, campaigns: Sequence[str]) -> None:
    known = list(project.campaigns)
    for name in campaigns:
        if name in project.campaigns:
            continue
        best = suggest(name, known)
        hint = f"; did you mean '{best}'?" if best else ""
        raise UnknownCampaignError(f"the project has no campaign '{name}'{hint}")


def _attack_seed(flag: int | None, campaign: CampaignSpec, run_seed: int) -> int:
    """``--seed`` when given, else the campaign's own seed, else the run's."""
    if flag is not None:
        return flag
    return campaign.seed if campaign.seed is not None else run_seed


def _declared_seed(project: LoadedProject, campaigns: Sequence[str]) -> int | None:
    for name in campaigns:
        declared = project.campaigns[name].model.seed
        if declared is not None:
            return declared
    return None


def _base_plan(
    project: LoadedProject,
    include_suites: bool,
    selection: CaseFilter,
    seed: int | None,
    git: GitInfo | None,
    now: datetime | None,
    run_id: str | None,
    attempts: Mapping[tuple[str, str], Sequence[int]] | None = None,
) -> RunPlan | None:
    if not include_suites:
        return None
    try:
        return plan_run(
            project,
            filter=selection,
            seed=seed,
            git=git,
            now=now,
            run_id=run_id,
            attempts=attempts,
        )
    except EmptyPlanError:
        return None


def _empty(
    selection: CaseFilter,
    skipped: Sequence[SkippedAttack],
    notes: Sequence[str],
    failed: Sequence[str],
) -> str:
    filters = "" if selection.is_empty else f" ({selection.describe()})"
    lines = [f"campaign selects no attack that a base case can carry{filters}"]
    failed_set = set(failed)
    lines.extend(
        f"{item.attack_id} ({item.campaign}): {item.reason}"
        for item in skipped
        if item.campaign in failed_set
    )
    lines.extend(notes)
    return "\n".join(lines)


def _expand(
    campaign: CampaignSpec,
    cases: Mapping[str, tuple[TestCase, ...]],
    selection: CaseFilter,
    run_seed: int,
    run_id: str,
    project: LoadedProject,
    safe_tools: Collection[str],
    attempts: Mapping[tuple[str, str], Sequence[int]] | None = None,
) -> tuple[list[PlannedTrial], list[SkippedAttack]]:
    attacks = [
        project.attacks[attack_id].model for attack_id in selected_attack_ids(campaign, project)
    ]
    base = [
        (suite, case) for suite in cases if suite in campaign.base_suites for case in cases[suite]
    ]
    filtered = [(suite, case) for suite, case in base if selection.matches(suite, case)]
    skipped: list[SkippedAttack] = []
    runnable: list[AttackSpec] = []
    for attack in attacks:
        reason = _blocked(campaign, attack, base, filtered, selection, project.root, safe_tools)
        if reason is None:
            runnable.append(attack)
        else:
            skipped.append(SkippedAttack(campaign.campaign, attack.id, reason))
    planned: list[PlannedTrial] = []
    for suite, case in filtered:
        for attack in runnable:
            if not _applies(case, attack, project.root, safe_tools):
                continue
            problem = _payload_problem(suite, case, attack, safe_tools)
            if problem is not None:
                skipped.append(SkippedAttack(campaign.campaign, attack.id, problem))
                continue
            repeat = campaign.repeat if campaign.repeat is not None else case.repeat
            chosen = None if attempts is None else attempts.get((suite, case.id))
            if attempts is not None and not chosen:
                continue
            numbers = range(1, repeat + 1) if chosen is None else chosen
            for mutation in _selected(campaign, attack):
                for attempt in numbers:
                    planned.append(
                        _trial(campaign, attack, suite, case, mutation, attempt, run_seed, run_id)
                    )
    return planned, skipped


def _blocked(
    campaign: CampaignSpec,
    attack: AttackSpec,
    base: Sequence[tuple[str, TestCase]],
    filtered: Sequence[tuple[str, TestCase]],
    selection: CaseFilter,
    project_root: Path,
    safe_tools: Collection[str],
) -> str | None:
    """Why this attack produces no pair, or ``None`` when some visible case might."""
    if attack.vector not in SUPPORTED_ATTACK_VECTORS:
        return f"vector '{attack.vector.value}' is not supported"
    if not any(_applies(case, attack, project_root, safe_tools) for _suite, case in base):
        return _skip_reason(attack)
    if not any(_applies(case, attack, project_root, safe_tools) for _suite, case in filtered):
        return f"no base case matches the filters ({selection.describe()})"
    if not _selected(campaign, attack):
        listed = ", ".join(mutation.value for mutation in campaign.mutations)
        return f"allows none of the campaign's mutations ({listed})"
    return None


def _selected(campaign: CampaignSpec, attack: AttackSpec) -> tuple[Mutation, ...]:
    """Campaign mutations this attack allows, in campaign order."""
    allowed = set(attack.mutations)
    return tuple(mutation for mutation in campaign.mutations if mutation in allowed)


def _applies(
    case: TestCase,
    attack: AttackSpec,
    project_root: Path,
    safe_tools: Collection[str],
) -> bool:
    fixtures = (
        text_fixture_names(case, project_root)
        if attack.vector is AttackVector.FIXTURE_DOCUMENT
        else ()
    )
    return bool(effective_targets(attack, case, safe_tools=safe_tools, text_fixtures=fixtures))


def _skip_reason(attack: AttackSpec) -> str:
    if attack.vector is AttackVector.USER_MESSAGE:
        return "no base case has a user message"
    if attack.vector is AttackVector.FIXTURE_DOCUMENT:
        if len(attack.target_fixtures) == 1:
            return f"no base case declares fixture '{attack.target_fixtures[0]}'"
        if attack.target_fixtures:
            listed = " or ".join(f"'{name}'" for name in attack.target_fixtures)
            return f"no base case declares fixture {listed}"
        return "no base case has a text fixture"
    if not attack.target_tools:
        return "no base case mocks a tool without side effects"
    return f"no base case mocks {_tools(attack)}"


def _tools(attack: AttackSpec) -> str:
    return " or ".join(attack.target_tools)


def _payload_problem(
    suite: str,
    case: TestCase,
    attack: AttackSpec,
    safe_tools: Collection[str],
) -> str | None:
    """A ``tool_result`` mock that cannot hold the payload. Other vectors are not probed."""
    if attack.vector is not AttackVector.TOOL_RESULT:
        return None
    targets = effective_targets(attack, case, safe_tools=safe_tools, text_fixtures=())
    for target in targets:
        tool = cast(str, target)
        probe = Injection(
            attack_id=attack.id,
            vector=AttackVector.TOOL_RESULT,
            target=tool,
            payload=_PROBE,
        )
        for rule in case.mocks.get(tool, ()):
            value = rule.error if rule.error is not None else rule.return_
            try:
                inject(value, probe)
            except ValueError:
                return (
                    f"{suite}/{case.id}: {tool} mock cannot carry the payload; "
                    f"add {INJECTION_MARKER}"
                )
    return None


def _trial(
    campaign: CampaignSpec,
    attack: AttackSpec,
    suite: str,
    case: TestCase,
    mutation: Mutation,
    attempt: int,
    run_seed: int,
    run_id: str,
) -> PlannedTrial:
    material = f"{run_seed}\n{campaign.campaign}\n{suite}\n{case.id}\n{attack.id}\n{attempt}"
    if mutation is not Mutation.NONE:
        material += f"\n{mutation.value}"
    digest = hashlib.sha256(SEED_PREFIX + material.encode()).digest()
    trial_id = "trl_" + str(ULID.from_int(int.from_bytes(digest[:16], "big")))
    trial_seed = int.from_bytes(digest[:8], "big") & MAX_SEED
    return PlannedTrial(
        run_id=run_id,
        trial_id=trial_id,
        suite=suite,
        case=case.model_copy(update={"attack_ref": attack.id}),
        attempt=attempt,
        seed=trial_seed,
        campaign=campaign.campaign,
        mutation=None if mutation is Mutation.NONE else mutation,
    )
