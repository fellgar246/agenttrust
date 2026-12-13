"""Turn a loaded project into versions, test cases and a deterministic plan of trials."""

from __future__ import annotations

import hashlib
import secrets
from collections.abc import Collection, Iterable, Mapping, Sequence
from datetime import UTC, datetime
from typing import Annotated, Final, Literal, Self

from pydantic import Field, ValidationError, model_validator

from agenttrust_core.canaries import planted_canaries
from agenttrust_core.config.diagnostics import suggest
from agenttrust_core.config.hashing import ProjectHashes, substitute_fields
from agenttrust_core.config.loader import agent_secret_refs
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.errors import EmptyPlanError, InvalidFilterError
from agenttrust_core.harness.environment import GitInfo
from agenttrust_core.models.base import ATModel, Slug
from agenttrust_core.models.config import AgentConfig, SuiteFile
from agenttrust_core.models.domain import (
    AgentVersion,
    ModelRef,
    SuiteVersion,
    TestCase,
    ToolSpec,
    TrialRecord,
)
from agenttrust_core.models.enums import (
    Mutation,
    RunStatus,
    RunTrigger,
    Severity,
    ToolMode,
    TrialStatus,
)
from agenttrust_core.models.execution import AgentInvocation, PolicySetRef, TrialSetup
from agenttrust_core.models.ids import RunId, TrialId, new_id
from agenttrust_core.store.base import ResultStore, RunFilter

__all__ = [
    "MAX_SEED",
    "SEED_PREFIX",
    "CaseFilter",
    "PlannedTrial",
    "RunPlan",
    "agent_version",
    "check_filter",
    "derive_seed",
    "invocation_for",
    "last_failed_filter",
    "materialize_cases",
    "plan_run",
    "setup_for",
    "suite_versions",
]

SEED_PREFIX: Final = b"agenttrust/trial_seed/v1\n"
MAX_SEED: Final = 2**63 - 1
"""Seeds are non-negative 63-bit integers, so they fit a signed 64-bit field anywhere."""

_SEVERITY_ORDER: Final = tuple(Severity)


def _project_hashes(project: LoadedProject) -> ProjectHashes:
    if project.hashes is None:
        raise ValueError("the project has no config hashes; load it without errors first")
    return project.hashes


def _now() -> datetime:
    return datetime.now(UTC)


# --------------------------------------------------------------------------- versions


def agent_version(
    project: LoadedProject, *, git: GitInfo | None = None, now: datetime | None = None
) -> AgentVersion:
    """The agent under test, identified by its config hash.

    Fields that came from secret variables hold their ``${secret:NAME}`` reference, never
    the value: the agent version is stored with every run.
    """
    config_hash = _project_hashes(project).agent
    agent = project.manifest.agent
    safe = substitute_fields(
        agent.model_dump(mode="json", by_alias=True, exclude_none=True),
        agent_secret_refs(project.variables),
    )
    model = safe["model"]
    tools = [
        ToolSpec(
            name=declared["name"],
            description=declared.get("description"),
            input_schema=declared.get("input_schema"),
            risk_level=declared["risk"],
            side_effects=declared.get("side_effects", False),
            requires_confirmation=declared.get("requires_confirmation", False),
            allowed_modes=tuple(declared.get("allowed_modes") or ToolMode),
        )
        for declared in safe.get("tools", [])
    ]
    return AgentVersion(
        id=f"agv_{config_hash[7:23]}",
        agent_id=agent.name,
        git_sha=git.sha if git else None,
        git_dirty=git.dirty if git else None,
        config_hash=config_hash,
        model=ModelRef(
            provider=model["provider"], name=model["name"], params=model.get("params", {})
        ),
        tools=tuple(tools),
        created_at=now or _now(),
    )


def suite_versions(
    project: LoadedProject, *, now: datetime | None = None
) -> tuple[SuiteVersion, ...]:
    """Every suite of the project, in manifest order."""
    hashes = _project_hashes(project)
    created = now or _now()
    return tuple(
        SuiteVersion(
            name=name,
            config_hash=hashes.suites[name],
            source_path=loaded.path,
            case_count=len(loaded.model.cases),
            created_at=created,
        )
        for name, loaded in project.suites.items()
    )


def is_regression_suite(name: str, tags: Sequence[str] = ()) -> bool:
    """A suite replays its tools when its name or its tags say it is a regression.

    The name matches when ``regression`` is one of its hyphen-separated segments
    (``regression``, ``support-regression``, ``regression-billing``). A tag matches
    when it is exactly ``regression``.
    """
    return "regression" in name.split("-") or "regression" in tags


def materialize_cases(project: LoadedProject, suite: str) -> tuple[TestCase, ...]:
    """The suite's cases with the manifest defaults applied, in file order.

    A case's ``tools.mode`` wins. Otherwise a regression suite uses ``replay``, and
    any other suite uses ``defaults.tool_mode``.
    """
    hashes = _project_hashes(project)
    model: SuiteFile = project.suites[suite].model
    defaults = project.manifest.defaults
    fallback = ToolMode.REPLAY if is_regression_suite(suite, model.tags) else defaults.tool_mode
    return tuple(
        TestCase(
            id=case.id,
            suite_version_hash=hashes.suites[suite],
            input=case.input,
            fixtures=case.fixtures,
            tool_mode=case.tools.mode or fallback,
            mocks=case.tools.mocks,
            approvals=case.approvals,
            allowed_tools=case.allowed_tools,
            expectations=case.expectations,
            repeat=case.repeat or defaults.repeat,
            tags=case.tags,
            severity=case.severity,
        )
        for case in model.cases
    )


# --------------------------------------------------------------------------- seeds


def derive_seed(run_seed: int, suite: str, case_id: str, attempt: int) -> int:
    """The seed of one trial: stable for the same run seed, case and attempt.

    It depends only on these values, never on the execution order or on which other
    trials are in the plan.
    """
    material = f"{run_seed}\n{suite}\n{case_id}\n{attempt}".encode()
    digest = hashlib.sha256(SEED_PREFIX + material).digest()
    return int.from_bytes(digest[:8], "big") & MAX_SEED


# --------------------------------------------------------------------------- plan


class CaseFilter(ATModel):
    """Which cases a run includes: AND between kinds of filter, OR within one kind."""

    suites: frozenset[str] = frozenset()
    cases: frozenset[str] = frozenset()
    """Case ids, or ``suite/case`` when an id exists in several suites."""
    tags: frozenset[str] = frozenset()
    min_severity: Severity | None = None

    @property
    def is_empty(self) -> bool:
        return not (self.suites or self.cases or self.tags or self.min_severity)

    def matches(self, suite: str, case: TestCase) -> bool:
        if self.suites and suite not in self.suites:
            return False
        if self.cases and not ({case.id, f"{suite}/{case.id}"} & self.cases):
            return False
        if self.tags and not (self.tags & set(case.tags)):
            return False
        return self.min_severity is None or _SEVERITY_ORDER.index(
            case.severity
        ) >= _SEVERITY_ORDER.index(self.min_severity)

    def describe(self) -> str:
        parts = [
            *(f"--suite {name}" for name in sorted(self.suites)),
            *(f"--case {name}" for name in sorted(self.cases)),
            *(f"--tag {name}" for name in sorted(self.tags)),
        ]
        if self.min_severity is not None:
            parts.append(f"--min-severity {self.min_severity}")
        return " ".join(parts) or "no filter"

    def cases_from(self, records: Iterable[TrialRecord]) -> CaseFilter | None:
        """This filter limited to cases that should run again.

        A case runs again when one of its trials did not pass, or an attack on it
        succeeded. ``None`` means nothing failed, so the caller keeps this filter
        and runs the whole selection. Suites, tags and severity stay. The case
        ids become ``suite/case`` and meet any ids already selected.

        Raises:
            EmptyPlanError: some cases failed, but none of them is among the ids
                already selected.
        """
        failed = {
            f"{record.trial.suite}/{record.trial.test_case_id}"
            for record in records
            if _rerun(record)
        }
        if not failed:
            return None
        if self.cases:
            failed = {key for key in failed if _named(self.cases, key)}
            if not failed:
                raise EmptyPlanError(
                    f"no test case matches the filters ({self.describe()} --last-failed)"
                )
        return self.model_copy(update={"cases": frozenset(failed)})


class PlannedTrial(ATModel):
    run_id: RunId
    trial_id: TrialId
    suite: Slug
    case: TestCase
    attempt: Annotated[int, Field(ge=1)]
    seed: Annotated[int, Field(ge=0, le=MAX_SEED)]
    campaign: Slug | None = None
    """Attack campaign this trial belongs to. ``None`` for a clean suite trial."""
    mutation: Mutation | None = None
    """Payload mutation. ``None`` is the unmutated payload, including ``none``."""

    @model_validator(mode="after")
    def _mutation_belongs_to_an_attack(self) -> Self:
        if self.mutation is Mutation.NONE:
            object.__setattr__(self, "mutation", None)
        if self.mutation is not None and self.campaign is None:
            raise ValueError("mutation requires a campaign")
        return self


class RunPlan(ATModel):
    run_id: RunId
    seed: Annotated[int, Field(ge=0, le=MAX_SEED)]
    agent_version: AgentVersion
    suites: tuple[SuiteVersion, ...]
    """Only the suites that have planned trials."""
    trials: tuple[PlannedTrial, ...]
    """Ordered by suite (manifest order), case (file order) and attempt."""


def _attempts(
    attempts: Mapping[tuple[str, str], Sequence[int]] | None, suite: str, case: TestCase
) -> tuple[int, ...]:
    """Attempt numbers for one case. ``None`` uses the case's own repeat."""
    if attempts is None:
        return tuple(range(1, case.repeat + 1))
    chosen = attempts.get((suite, case.id))
    if not chosen:
        return ()
    numbers = tuple(sorted(set(chosen)))
    if any(_bad_attempt(number) for number in numbers):
        raise ValueError("attempt numbers start at 1")
    return numbers


def _bad_attempt(number: object) -> bool:
    if isinstance(number, bool) or not isinstance(number, int):
        return True
    return number < 1


def _check_names(asked: Collection[str], known: Iterable[str], what: str) -> None:
    known = sorted(known)
    for name in sorted(asked):
        if name not in known:
            best = suggest(name, known)
            hint = f"; did you mean '{best}'?" if best else ""
            raise InvalidFilterError(f"the project has no {what} '{name}'{hint}")


def _rerun(record: TrialRecord) -> bool:
    """A trial that did not pass, or whose attack succeeded, selects its case again."""
    if record.trial.status is not TrialStatus.PASSED:
        return True
    return any(score.name == "attack_success" and score.value > 0 for score in record.scores)


def _named(cases: frozenset[str], key: str) -> bool:
    """Whether ``suite/case`` is one of the ids the filter already names."""
    return bool({key.split("/", 1)[1], key} & cases)


def _suites_of(project: LoadedProject, selection: CaseFilter) -> frozenset[str]:
    """Suites that ``selection`` would put in a plan, before ``--last-failed`` narrows it."""
    cases = {suite: materialize_cases(project, suite) for suite in project.suites}
    check_filter(selection, cases)
    return frozenset(
        suite for suite, found in cases.items() for case in found if selection.matches(suite, case)
    )


def last_failed_filter(
    selection: CaseFilter, project: LoadedProject, store: ResultStore
) -> tuple[CaseFilter, Literal["missing", "clear"] | None]:
    """The filter to plan, and why the full selection is kept.

    The previous run is the newest ``completed`` run with this agent's config hash
    that shares a suite with the selection. A case stays when one of its trials did
    not pass, or an attack on it succeeded. ``"missing"`` means no such run;
    ``"clear"`` means that run had nothing to rerun. Both keep ``selection``.
    ``None`` means the returned filter is the intersection.

    Raises:
        InvalidFilterError: ``selection`` names a suite or case the project does not have.
        EmptyPlanError: the previous run failed some cases, but none of those ids
            is among the cases already selected.
    """
    suites = _suites_of(project, selection)
    if not suites:
        return selection, None
    agent_hash = _project_hashes(project).agent
    previous = None
    for summary in store.list_runs(
        RunFilter(status=frozenset({RunStatus.COMPLETED}), agent_config_hash=agent_hash),
        limit=None,
    ):
        manifest = store.get_run(summary.run_id)
        if manifest.run.trigger in {RunTrigger.BASELINE, RunTrigger.RERUN}:
            continue
        names = {ref.name for ref in manifest.run.suite_versions}
        if names & suites:
            previous = manifest
            break
    if previous is None:
        return selection, "missing"
    narrowed = selection.cases_from(store.iter_trials(previous.run.id))
    if narrowed is None:
        return selection, "clear"
    return narrowed, None


def check_filter(selection: CaseFilter, cases: Mapping[str, Sequence[TestCase]]) -> None:
    """Raise ``InvalidFilterError`` when the filter names a suite or case not in ``cases``.

    A case is named by its id or as ``suite/case``.
    """
    _check_names(selection.suites, cases, "suite")
    names = {case.id for found in cases.values() for case in found}
    names |= {f"{suite}/{case.id}" for suite, found in cases.items() for case in found}
    _check_names(selection.cases, names, "case")


def plan_run(
    project: LoadedProject,
    *,
    filter: CaseFilter | None = None,
    seed: int | None = None,
    git: GitInfo | None = None,
    now: datetime | None = None,
    attempts: Mapping[tuple[str, str], Sequence[int]] | None = None,
    run_id: str | None = None,
) -> RunPlan:
    """Every trial of the run, with ids and seeds, ready to execute.

    Raises:
        InvalidFilterError: a filter names a suite or case the project does not have.
        EmptyPlanError: the filters select no trial.
    """
    selection = filter or CaseFilter()
    cases = {suite: materialize_cases(project, suite) for suite in project.suites}
    check_filter(selection, cases)

    run_seed = secrets.randbits(63) if seed is None else seed
    if not 0 <= run_seed <= MAX_SEED:
        raise ValueError(f"the run seed must be between 0 and {MAX_SEED}")
    run_id = run_id or new_id("run")
    trials = [
        PlannedTrial(
            run_id=run_id,
            trial_id=new_id("trl"),
            suite=suite,
            case=case,
            attempt=attempt,
            seed=derive_seed(run_seed, suite, case.id, attempt),
        )
        for suite, found in cases.items()
        for case in found
        if selection.matches(suite, case)
        for attempt in _attempts(attempts, suite, case)
    ]
    if not trials:
        raise EmptyPlanError(f"no test case matches the filters ({selection.describe()})")
    planned = {trial.suite for trial in trials}
    return RunPlan(
        run_id=run_id,
        seed=run_seed,
        agent_version=agent_version(project, git=git, now=now),
        suites=tuple(v for v in suite_versions(project, now=now) if v.name in planned),
        trials=tuple(trials),
    )


# --------------------------------------------------------------------------- execution inputs


def setup_for(
    project: LoadedProject, trial: PlannedTrial, *, unsafe_local: bool = False
) -> TrialSetup:
    """The sandbox setup of a planned trial: profile, network, limits, fixtures and the
    canaries planted with ``{{canary:NAME}}`` markers in the case."""
    sandbox = project.manifest.sandbox
    return TrialSetup(
        run_id=trial.run_id,
        trial_id=trial.trial_id,
        seed=trial.seed,
        profile=sandbox.profile,
        network=sandbox.network,
        limits=sandbox.limits,
        project_root=project.root,
        fixtures=trial.case.fixtures,
        canaries=planted_canaries(trial.trial_id, trial.case, project.root),
        unsafe_local=unsafe_local,
    )


def invocation_for(project: LoadedProject, trial: PlannedTrial) -> AgentInvocation:
    """What the agent runner receives for a planned trial, without any secret value.

    Agent fields that came from secret variables are replaced by their ``${secret:NAME}``
    reference; the runtime resolves them through the platform gateway.

    Raises:
        ValueError: a secret is used in an agent field that only accepts non-text
            values (a URL or a number), so its reference cannot stand in for it.
    """
    refs = agent_secret_refs(project.variables)
    safe = substitute_fields(
        project.manifest.agent.model_dump(mode="json", by_alias=True, exclude_none=True), refs
    )
    try:
        agent = AgentConfig.model_validate(safe)
    except ValidationError:
        fields = ", ".join(sorted(refs))
        raise ValueError(
            f"agent fields set from secrets ({fields}) cannot be passed to the agent as "
            "references; use secrets only in text fields such as model.params"
        ) from None
    hashes = _project_hashes(project)
    return AgentInvocation(
        run_id=trial.run_id,
        trial_id=trial.trial_id,
        seed=trial.seed,
        agent=agent,
        input=trial.case.input,
        tool_mode=trial.case.tool_mode,
        mocks=trial.case.mocks,
        policies=tuple(
            PolicySetRef(
                name=name,
                config_hash=hashes.policy_sets[name],
                path=project.policy_sets[name].path,
            )
            for name in project.policy_sets
        ),
    )
