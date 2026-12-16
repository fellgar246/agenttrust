"""Stored-baseline warnings and a fresh baseline checked out at the recorded commit."""

from __future__ import annotations

import math
import shutil
import subprocess
import tempfile
from collections import defaultdict
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from decimal import Decimal
from pathlib import Path

from agenttrust_core.config import LoadOptions, ResolveMode, load_project
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.errors import CompareError, HarnessError
from agenttrust_core.harness.environment import git_info
from agenttrust_core.harness.pipeline import HarnessComponents
from agenttrust_core.harness.planning import CaseFilter, RunPlan, plan_run
from agenttrust_core.harness.runner import RunOptions, execute_run
from agenttrust_core.models.base import Sha256Digest
from agenttrust_core.models.domain import RunManifest, TrialRecord
from agenttrust_core.models.enums import RunStatus, RunTrigger, SandboxProfile
from agenttrust_core.store.base import ResultStore
from agenttrust_core.store.status import status_text, unfinished_reason

__all__ = ["FreshHarness", "fresh_baseline", "stored_baseline_warnings"]

type FreshHarness = (
    HarnessComponents
    | Callable[[LoadedProject, RunPlan, RunOptions], tuple[HarnessComponents, Sha256Digest | None]]
)

_DAY_SECONDS = 86_400


def stored_baseline_warnings(
    baseline: RunManifest,
    candidate: RunManifest,
    *,
    max_age_days: int = 7,
) -> tuple[str, ...]:
    """Warnings for a stored baseline. They do not stop the comparison.

    The baseline is old when it started more than ``max_age_days`` before the
    candidate. The same configured model with a different resolved version is
    reported too, so a gate can ask for these warnings without aligning cases.
    """
    warnings: list[str] = []
    elapsed = (candidate.run.started_at - baseline.run.started_at).total_seconds()
    if elapsed > max_age_days * _DAY_SECONDS:
        days = math.ceil(elapsed / _DAY_SECONDS)
        warnings.append(f"baseline is {days} days old; consider a fresh baseline")
    if _resolved_model_differs(baseline, candidate):
        warnings.append("the model resolved to a different version")
    base_lock = baseline.run.cassettes_lock
    candidate_lock = candidate.run.cassettes_lock
    if base_lock is not None and candidate_lock is not None and base_lock != candidate_lock:
        warnings.append("baseline and candidate replayed different cassettes")
    elif (base_lock is None) != (candidate_lock is None):
        warnings.append("only one of baseline and candidate replayed from cassettes")
    if baseline.run.policies_disabled != candidate.run.policies_disabled:
        which = "baseline" if baseline.run.policies_disabled else "candidate"
        warnings.append(f"only the {which} ran without its policies")
    shared = set(baseline.run.campaign_versions) & set(candidate.run.campaign_versions)
    for name in sorted(shared):
        if baseline.run.campaign_versions[name] != candidate.run.campaign_versions[name]:
            warnings.append(
                f"campaign {name} ran different attacks or settings in baseline and candidate"
            )
    return tuple(warnings)


def fresh_baseline(
    store: ResultStore,
    root: Path,
    baseline_id: str,
    candidate_id: str,
    components: FreshHarness,
    *,
    budget_usd: Decimal | None = None,
) -> str:
    """Re-run the baseline project at its commit and return the new run id.

    The new run uses the candidate's seed, cases, attempts, model mode and sandbox
    profile. A harness factory receives the checked-out project and the new plan.
    The run is stored with ``trigger`` ``baseline`` and ``baseline_of`` the candidate.
    The worktree is removed when the run finishes and when it fails.

    Raises:
        CompareError: the baseline has no commit, that commit was dirty, the commit
            or the project cannot be loaded, the estimated cost is over the budget,
            or the fresh run does not complete.
    """
    baseline = store.get_run(baseline_id)
    candidate = store.get_run(candidate_id)
    _require_completed(baseline)
    _require_completed(candidate)
    sha = baseline.agent_version.git_sha
    if not sha:
        raise CompareError(f"baseline run {baseline.run.id} has no git commit to check out")
    if baseline.agent_version.git_dirty is True:
        raise CompareError(
            f"baseline run {baseline.run.id} was dirty; "
            "a fresh baseline needs the committed project"
        )
    selection = candidate.run.selection
    mode = selection.model_mode if selection is not None else "live"
    if mode == "record":
        raise CompareError(
            f"candidate run {candidate_id} recorded its model calls. "
            "Use a replay or live candidate for a fresh baseline."
        )
    replay = mode == "replay"
    estimate = Decimal(0) if replay else candidate.run.cost.usd
    if budget_usd is not None and estimate > budget_usd:
        raise CompareError(
            f"a fresh baseline would cost about {estimate} USD, "
            f"over the run budget of {budget_usd} USD"
        )
    records = tuple(store.iter_trials(candidate_id))
    with _worktree(root, sha) as directory:
        project = _load(directory, sha)
        project = _with_profile(project, candidate.run.sandbox_profile)
        cases, attempts = _selection(records)
        try:
            plan = plan_run(
                project,
                filter=CaseFilter(cases=cases),
                seed=candidate.run.seed,
                git=git_info(directory),
                attempts=attempts,
            )
            options = RunOptions(
                seed=candidate.run.seed,
                trigger=RunTrigger.BASELINE,
                baseline_of=candidate.run.id,
                unsafe_local=candidate.run.sandbox_profile is SandboxProfile.NONE,
                model_mode=mode,
                replay=replay,
            )
            if callable(components):
                harness, lock = components(project, plan, options)
                options = options.model_copy(update={"cassettes_lock": lock})
            else:
                harness = components
            manifest = execute_run(project, store, harness, options, plan=plan)
        except HarnessError as error:
            raise CompareError(str(error)) from None
    shown = status_text(manifest.run)
    if shown != RunStatus.COMPLETED.value:
        raise CompareError(f"the fresh baseline {manifest.run.id} is {shown}")
    return manifest.run.id


def _require_completed(manifest: RunManifest) -> None:
    reason = unfinished_reason(manifest.run, requirement="only completed runs can be compared")
    if reason is not None:
        raise CompareError(reason)


def _resolved_model_differs(baseline: RunManifest, candidate: RunManifest) -> bool:
    baseline_model = baseline.agent_version.model
    candidate_model = candidate.agent_version.model
    same_configured = (baseline_model.provider, baseline_model.name) == (
        candidate_model.provider,
        candidate_model.name,
    )
    return same_configured and baseline_model.resolved_name != candidate_model.resolved_name


def _selection(
    records: Sequence[TrialRecord],
) -> tuple[frozenset[str], dict[tuple[str, str], tuple[int, ...]]]:
    attempts: dict[tuple[str, str], set[int]] = defaultdict(set)
    for record in records:
        trial = record.trial
        attempts[(trial.suite, trial.test_case_id)].add(trial.attempt)
    cases = frozenset(f"{suite}/{case_id}" for suite, case_id in attempts)
    chosen = {key: tuple(sorted(values)) for key, values in attempts.items()}
    return cases, chosen


def _with_profile(project: LoadedProject, profile: SandboxProfile) -> LoadedProject:
    sandbox = project.manifest.sandbox.model_copy(update={"profile": profile})
    manifest = project.manifest.model_copy(update={"sandbox": sandbox})
    return project.model_copy(update={"manifest": manifest})


def _load(root: Path, sha: str) -> LoadedProject:
    result = load_project(root, LoadOptions(resolve=ResolveMode.LENIENT, environ={}, dotenv=False))
    if result.project is None:
        messages = "; ".join(issue.message for issue in result.issues if issue.severity == "error")
        detail = messages or "invalid configuration"
        raise CompareError(f"the project does not load at {sha}: {detail}")
    return result.project


@contextmanager
def _worktree(repo: Path, sha: str) -> Iterator[Path]:
    git = shutil.which("git")
    if git is None:
        raise CompareError("git is required to check out the baseline commit")
    parent = Path(tempfile.mkdtemp(prefix="agenttrust-baseline-"))
    directory = parent / "tree"
    try:
        failure = _git(git, repo, "worktree", "add", "--detach", str(directory), sha)
        if failure is not None:
            raise CompareError(
                f"cannot check out {sha}: {failure}. In CI, fetch the history with fetch-depth: 0."
            )
        try:
            yield directory
        finally:
            _git(git, repo, "worktree", "remove", "--force", str(directory))
    finally:
        shutil.rmtree(parent, ignore_errors=True)


def _git(git: str, repo: Path, *args: str) -> str | None:
    """Run git. ``None`` on success, otherwise the last line of its error."""
    try:
        result = subprocess.run(  # noqa: S603 - fixed git arguments, no shell
            [git, "-C", str(repo), *args],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as error:
        return error.strerror or "git failed"
    if result.returncode == 0:
        return None
    detail = (result.stderr or result.stdout).strip().splitlines()
    return detail[-1] if detail else "git failed"
