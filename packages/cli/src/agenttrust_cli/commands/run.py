"""``agenttrust run``: execute the suites, store the run and write its reports."""

from __future__ import annotations

import secrets
import signal
import threading
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import replace
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from types import FrameType
from typing import Annotated, Final, cast

import typer
from rich.console import Console
from rich.text import Text

from agenttrust_adversarial import AttackHook, campaign_notes, plan_with_campaigns
from agenttrust_cli.components import ComponentUnavailableError, load_components
from agenttrust_cli.logs import capture_log, redactor
from agenttrust_cli.messages import CATALOG, text
from agenttrust_cli.output import EXIT_ERRORS, EXIT_OK, display_path, fail, make_console
from agenttrust_cli.projects import open_project, print_issues, resolve_mode
from agenttrust_cli.summary import render_summary
from agenttrust_core.config import ValidateReport
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.errors import (
    CassetteError,
    CassetteLockError,
    HarnessError,
    InvalidObjectKeyError,
    PluginError,
    RunNotFoundError,
    SecretNotFoundError,
)
from agenttrust_core.evaluators import CaseEvaluator
from agenttrust_core.harness import (
    CaseFilter,
    HarnessComponents,
    RunOptions,
    RunPlan,
    execute_run,
)
from agenttrust_core.harness.environment import ci_provider, git_info
from agenttrust_core.harness.planning import last_failed_filter, plan_run
from agenttrust_core.harness.resume import (
    ResumeBusyError,
    claim_resume,
    config_changes,
    delete_orphan_files,
    drop_finished,
    filter_of,
    release_resume,
    resume_block,
)
from agenttrust_core.judges import Judges, judge_cassette
from agenttrust_core.llm import (
    PROVIDER_KEYS,
    Gateway,
    GatewayMode,
    cassette_seeds,
    default_providers,
)
from agenttrust_core.llm.lock import check_lock, update_lock, verify_lock
from agenttrust_core.logging import get_logger
from agenttrust_core.models.base import Sha256Digest
from agenttrust_core.models.config import LlmJudgeExpectation
from agenttrust_core.models.domain import RunManifest, RunSelection, TrialRecord
from agenttrust_core.models.enums import (
    ModelMode,
    RunStatus,
    RunTrigger,
    SandboxProfile,
    Severity,
    ToolMode,
)
from agenttrust_core.providers.local import EnvSecretStore
from agenttrust_core.redaction import Redactor
from agenttrust_core.reporting import (
    REPORT_FILES,
    ReportFormat,
    build_report,
    model_alias_warning,
    write_reports,
)
from agenttrust_core.store import BlobResultStore, ResultStore, open_local_store
from agenttrust_core.store.base import RunUpdate
from agenttrust_core.store.layout import artifact_key, store_root

__all__ = [
    "RUN_LOG",
    "RunLog",
    "SignalStop",
    "cannot_start",
    "execute",
    "handle_signals",
    "parse_formats",
    "run",
    "run_plan",
    "unwritable",
]

RUN_LOG: Final = "logs/run.log"
_DEFAULT_REPORTS: Final = "html,json,junit"
_HANDLED_SIGNALS: Final = (signal.SIGINT, signal.SIGTERM)

log = get_logger("cli.run")


def parse_formats(value: str) -> frozenset[ReportFormat]:
    """``html,json`` → the report formats; an unknown name is a usage error."""
    formats: set[ReportFormat] = set()
    for item in value.split(","):
        name = item.strip().lower()
        try:
            formats.add(ReportFormat(name))
        except ValueError:
            raise typer.BadParameter(text("run.bad_report", value=name)) from None
    return frozenset(formats)


class SignalStop:
    """Signal handler: the first Ctrl-C or SIGTERM stops new trials, a second Ctrl-C now."""

    def __init__(self, stop: threading.Event, console: Console) -> None:
        self.stop = stop
        self.console = console
        self.received: int | None = None

    def __call__(self, signum: int, frame: FrameType | None) -> None:
        if self.received is not None and signum == signal.SIGINT:
            raise KeyboardInterrupt
        if self.received is None:
            self.received = signum
            self.console.print(Text(text("run.stopping"), style="yellow"))
        self.stop.set()

    @property
    def exit_code(self) -> int | None:
        """``128 + signal``, the shell convention, once a signal was received."""
        return None if self.received is None else 128 + self.received


@contextmanager
def handle_signals(handler: SignalStop) -> Iterator[None]:
    """Route SIGINT and SIGTERM to ``handler`` while active, then restore the old handlers."""
    previous = {signum: signal.signal(signum, handler) for signum in _HANDLED_SIGNALS}
    try:
        yield
    finally:
        for signum, old in previous.items():
            signal.signal(signum, old)


class RunLog:
    """Writes the progress of the run to the log (and remembers the run id)."""

    def __init__(self) -> None:
        self.run_id: str | None = None

    def run_started(self, plan: RunPlan) -> None:
        self.run_id = plan.run_id
        log.info(
            "run %s started: %d trial(s), seed %d, agent %s",
            plan.run_id,
            len(plan.trials),
            plan.seed,
            plan.agent_version.id,
        )

    def trial_finished(self, record: TrialRecord) -> None:
        trial = record.trial
        error = f" ({trial.error.type})" if trial.error is not None else ""
        log.info(
            "trial %s %s/%s attempt %d: %s%s in %s ms",
            trial.id,
            trial.suite,
            trial.test_case_id,
            trial.attempt,
            trial.status.value,
            error,
            trial.latency_ms if trial.latency_ms is not None else "-",
        )

    def run_finished(self, manifest: RunManifest) -> None:
        counts = manifest.run.counts
        log.info(
            "run %s %s: %d passed, %d failed, %d timeout, %d error",
            manifest.run.id,
            manifest.run.status.value,
            counts.passed,
            counts.failed,
            counts.timeout,
            counts.error,
        )


def _exit_code(manifest: RunManifest | None, signals: SignalStop) -> int:
    if signals.exit_code is not None or manifest is None:
        return signals.exit_code or EXIT_ERRORS
    run = manifest.run
    if run.stop_reason is not None:
        return EXIT_ERRORS
    passed = run.status is RunStatus.COMPLETED and run.counts.passed == run.counts.total
    return EXIT_OK if passed else EXIT_ERRORS


def unwritable(errors: Console, error: OSError, root: Path) -> typer.Exit:
    """Exit 2 for a store path that cannot be written."""
    path = error.filename or store_root(root)
    return fail(errors, text("error.unwritable", path=path, reason=error.strerror))


def _load_components(loaded: LoadedProject, errors: Console) -> HarnessComponents:
    try:
        return load_components(loaded)
    except ComponentUnavailableError as error:
        component = error.component
        raise fail(
            errors,
            text("run.component_missing", component=component.name, module=component.module),
            text("run.component_missing.hint"),
        ) from None
    except PluginError as error:
        raise fail(errors, text("plugins.load_failed", detail=error)) from None


def _resume_conflicts(
    *,
    suite: Sequence[str] | None,
    case: Sequence[str] | None,
    tag: Sequence[str] | None,
    min_severity: Severity | None,
    seed: int | None,
    last_failed: bool,
    campaigns: Sequence[str],
    record: bool,
    without_policies: bool,
) -> tuple[str, ...]:
    """Flags that would build a different plan from the one stored with the run."""
    flags = [
        *(("--suite",) if suite else ()),
        *(("--case",) if case else ()),
        *(("--tag",) if tag else ()),
        *(("--min-severity",) if min_severity is not None else ()),
        *(("--seed",) if seed is not None else ()),
        *(("--last-failed",) if last_failed else ()),
        *(("--campaign",) if campaigns else ()),
        *(("--record",) if record else ()),
        *(("--without-policies",) if without_policies else ()),
    ]
    return tuple(flags)


def _stored_run(store: ResultStore, run_id: str, errors: Console) -> RunManifest:
    try:
        return store.get_run(run_id)
    except (RunNotFoundError, InvalidObjectKeyError):
        raise fail(errors, text("run.resume.missing", run_id=run_id)) from None


def _resume_plan(
    loaded: LoadedProject,
    store: ResultStore,
    components: HarnessComponents,
    options: RunOptions,
    signals: SignalStop,
    progress: RunLog,
    errors: Console,
    full_plan: RunPlan,
    run_id: str,
) -> RunManifest | None:
    """Take the resume lock, drop leftover files and run the trials that remain.

    The run's state and its records are read again once the lock is held. Another
    resume may have finished the run between the first check and the claim.
    """
    blob = cast(BlobResultStore, store)
    try:
        claim_resume(blob, run_id, datetime.now(UTC))
    except ResumeBusyError:
        raise fail(errors, text("run.resume.busy", run_id=run_id)) from None
    try:
        blocked = resume_block(blob.get_run(run_id).run, datetime.now(UTC))
        if blocked is not None:
            message, values = blocked
            raise fail(errors, text(message, **values))
        plan = drop_finished(full_plan, list(blob.iter_trials(run_id)))
        delete_orphan_files(blob, run_id)
        try:
            with handle_signals(signals):
                return execute_run(
                    loaded,
                    store,
                    components,
                    options,
                    observer=progress,
                    stop=signals.stop,
                    plan=plan,
                    resume=True,
                    metric_plan=full_plan,
                )
        except KeyboardInterrupt:
            signals.received = signals.received or signal.SIGINT
            return None
        except HarnessError as error:
            raise cannot_start(errors, error) from None
    finally:
        release_resume(blob, run_id)


def cannot_start(errors: Console, error: HarnessError) -> typer.Exit:
    """Exit 2 for a run the harness refused to start, with the hint for that error."""
    hint = f"run.hint.{type(error).__name__}"
    return fail(
        errors,
        text("run.cannot_start", reason=error),
        text(hint) if hint in CATALOG else None,
    )


def run_plan(
    loaded: LoadedProject,
    store: ResultStore,
    components: HarnessComponents,
    options: RunOptions,
    signals: SignalStop,
    progress: RunLog,
    errors: Console,
    plan: RunPlan | None = None,
) -> RunManifest | None:
    """Run it; ``None`` when a second Ctrl-C stopped it (the run is closed as cancelled)."""
    try:
        with handle_signals(signals):
            return execute_run(
                loaded,
                store,
                components,
                options,
                observer=progress,
                stop=signals.stop,
                plan=plan,
            )
    except KeyboardInterrupt:
        signals.received = signals.received or signal.SIGINT
        return None
    except HarnessError as error:
        raise cannot_start(errors, error) from None


def run(
    project: Annotated[
        Path | None, typer.Option("--project", help=text("option.project"), show_default=False)
    ] = None,
    suite: Annotated[
        list[str] | None, typer.Option("--suite", help=text("option.suite"), show_default=False)
    ] = None,
    case: Annotated[
        list[str] | None, typer.Option("--case", help=text("option.case"), show_default=False)
    ] = None,
    tag: Annotated[
        list[str] | None, typer.Option("--tag", help=text("option.tag"), show_default=False)
    ] = None,
    min_severity: Annotated[
        Severity | None,
        typer.Option("--min-severity", help=text("option.min_severity"), show_default=False),
    ] = None,
    concurrency: Annotated[
        int, typer.Option("--concurrency", help=text("option.concurrency"), min=1, max=64)
    ] = 4,
    seed: Annotated[
        int | None, typer.Option("--seed", help=text("option.seed"), show_default=False)
    ] = None,
    fail_fast: Annotated[bool, typer.Option("--fail-fast", help=text("option.fail_fast"))] = False,
    run_timeout: Annotated[
        float | None,
        typer.Option("--run-timeout", help=text("option.run_timeout"), show_default=False),
    ] = None,
    budget_usd: Annotated[
        float | None,
        typer.Option("--budget-usd", help=text("option.budget_usd"), show_default=False),
    ] = None,
    budget_tokens: Annotated[
        int | None,
        typer.Option("--budget-tokens", help=text("option.budget_tokens"), show_default=False),
    ] = None,
    retries: Annotated[
        int, typer.Option("--retries", help=text("option.retries"), min=0, max=10)
    ] = 2,
    last_failed: Annotated[
        bool, typer.Option("--last-failed", help=text("option.last_failed"))
    ] = False,
    campaign: Annotated[
        list[str] | None,
        typer.Option("--campaign", help=text("option.campaign"), show_default=False),
    ] = None,
    report: Annotated[str, typer.Option("--report", help=text("option.report"))] = _DEFAULT_REPORTS,
    record: Annotated[bool, typer.Option("--record", help=text("option.record"))] = False,
    model_mode: Annotated[
        ModelMode | None,
        typer.Option("--model-mode", help=text("option.model_mode"), show_default=False),
    ] = None,
    unsafe_local: Annotated[
        bool, typer.Option("--unsafe-local", help=text("option.unsafe_local"))
    ] = False,
    without_policies: Annotated[
        bool, typer.Option("--without-policies", help=text("option.without_policies"))
    ] = False,
    resume: Annotated[
        str | None, typer.Option("--resume", help=text("option.resume"), show_default=False)
    ] = None,
    strict_env: Annotated[
        bool, typer.Option("--strict-env", help=text("option.strict_env"))
    ] = False,
    lenient_env: Annotated[
        bool, typer.Option("--lenient-env", help=text("option.lenient_env"))
    ] = False,
    no_color: Annotated[bool, typer.Option("--no-color", help=text("option.no_color"))] = False,
) -> None:
    """Run the suites, and the attacked trials of ``--campaign`` when it is set."""
    execute(
        project=project,
        suite=suite,
        case=case,
        tag=tag,
        min_severity=min_severity,
        concurrency=concurrency,
        seed=seed,
        fail_fast=fail_fast,
        run_timeout=run_timeout,
        budget_usd=budget_usd,
        budget_tokens=budget_tokens,
        retries=retries,
        last_failed=last_failed,
        report=report,
        unsafe_local=unsafe_local,
        strict_env=strict_env,
        lenient_env=lenient_env,
        no_color=no_color,
        campaigns=tuple(campaign or ()),
        without_policies=without_policies,
        include_suites=True,
        record=record,
        model_mode=model_mode,
        resume=resume,
    )


def gateway_mode(
    loaded: LoadedProject, *, record: bool, model_mode: ModelMode | None, errors: Console
) -> GatewayMode:
    """``record`` with ``--record``, else ``--model-mode`` or the manifest's mode."""
    if record and model_mode is ModelMode.REPLAY:
        raise fail(errors, text("run.record_and_replay"))
    if record:
        return "record"
    chosen = model_mode if model_mode is not None else loaded.manifest.defaults.model_mode
    return "replay" if chosen is ModelMode.REPLAY else "live"


def cassette_seed(
    loaded: LoadedProject,
    mode: GatewayMode,
    seed: int | None,
    suites: Sequence[str],
    errors: Console,
) -> int | None:
    """The run's seed: ``--seed``, else the cassettes' when replaying or recording.

    The canaries of attacked trials depend on the seed, so a replay needs the seed of
    the recording, and a new recording keeps the seed of the cassettes it joins.
    """
    if seed is not None or mode == "live":
        return seed
    directory = loaded.manifest.defaults.cassettes
    try:
        seeds = cassette_seeds(loaded.root, directory, suites or tuple(loaded.suites))
    except CassetteError as error:
        raise fail(errors, text("run.cassette_invalid", reason=error)) from None
    if len(seeds) > 1:
        found = ", ".join(str(value) for value in sorted(seeds))
        raise fail(errors, text("run.cassette_seeds", seeds=found), text("run.cassette_seeds.hint"))
    if seeds:
        return seeds.pop()
    return secrets.randbits(63) if mode == "record" else None


def _cassettes_to_replay(plan: RunPlan, *, model_replay: bool) -> tuple[str, ...]:
    """Cassette paths a replay will read, relative to the cassettes directory."""
    found: list[str] = []
    seen: set[str] = set()
    for trial in plan.trials:
        if model_replay or trial.case.tool_mode is ToolMode.REPLAY:
            relative = f"{trial.suite}/{trial.case.id}.jsonl"
            if relative not in seen:
                seen.add(relative)
                found.append(relative)
    return tuple(found)


def _judge_cassettes(loaded: LoadedProject, plan: RunPlan) -> tuple[str, ...]:
    """The judge cassettes a replay will read, relative to the cassettes directory.

    Only those on disk: a trial whose judge was never recorded is left unevaluated.
    """
    directory = loaded.root / loaded.manifest.defaults.cassettes
    found: list[str] = []
    for trial in plan.trials:
        if not any(isinstance(item, LlmJudgeExpectation) for item in trial.case.expectations):
            continue
        relative = judge_cassette(trial.suite, trial.case.id)
        if relative not in found and (directory / relative).is_file():
            found.append(relative)
    return tuple(found)


def _credential_store(root: Path) -> EnvSecretStore:
    dotenv = root / ".env"
    return EnvSecretStore(dotenv_path=dotenv if dotenv.is_file() else None)


def _secret_reader(root: Path, secrets: Redactor) -> Callable[[str], str | None]:
    """Read a judge provider's key when its first call needs it; a missing key is ``None``.

    A key that is read is redacted from logs and cassettes.
    """
    store = _credential_store(root)

    def read(name: str) -> str | None:
        try:
            value = store.get(name).get_secret_value()
        except SecretNotFoundError:
            return None
        if value:
            redactor.add(value)
            secrets.add(value)
        return value or None

    return read


def judge_service(
    loaded: LoadedProject,
    mode: GatewayMode,
    seed: int | None,
    store: ResultStore,
    *,
    credentials_root: Path | None = None,
) -> Judges:
    """The judges that score the run's ``llm_judge`` expectations.

    They answer like the agent's model (live, record or replay), cache live answers in
    the result store, and never stop the run: a judge that cannot answer leaves the
    expectation unevaluated.
    """
    secrets = Redactor(loaded.secrets.values())
    return Judges(
        loaded,
        mode=mode,
        providers=default_providers(_secret_reader(credentials_root or loaded.root, secrets)),
        cache=store,
        seed=seed if seed is not None else 0,
        secrets=secrets,
    )


def with_model_services(
    loaded: LoadedProject,
    components: HarnessComponents,
    gateway: Gateway,
    judges: Judges,
    *,
    credentials_root: Path | None = None,
) -> HarnessComponents:
    """``components`` with the run's model gateway, live tool secrets and judges."""
    served = replace(
        components,
        models=gateway,
        tool_secrets=_tool_reader(credentials_root or loaded.root),
        note_secret=redactor.add,
    )
    if isinstance(served.evaluator, CaseEvaluator):
        served = replace(served, evaluator=served.evaluator.with_judges(judges))
    return served


def _tool_reader(root: Path) -> Callable[[str], str]:
    """Read a live tool's host variable from the environment, then from ``.env``."""
    store = _credential_store(root)

    def read(name: str) -> str:
        return store.get(name).get_secret_value()

    return read


def provider_key(
    loaded: LoadedProject,
    mode: GatewayMode,
    errors: Console,
    *,
    credentials_root: Path | None = None,
) -> str | None:
    """The API key of the agent's model provider, from the environment or ``.env``.

    Only the gateway on this machine uses it. Live and record runs need it when the
    provider takes one; a replay never does.
    """
    variable = PROVIDER_KEYS.get(loaded.manifest.agent.model.provider)
    if variable is None or mode == "replay":
        return None
    store = _credential_store(credentials_root or loaded.root)
    try:
        key = store.get(variable).get_secret_value()
    except SecretNotFoundError:
        key = ""
    if not key:
        raise fail(
            errors,
            text("run.provider_key_missing", variable=variable),
            text("run.provider_key_missing.hint"),
        )
    redactor.add(key)
    return key


def model_gateway(
    loaded: LoadedProject, mode: GatewayMode, seed: int | None, key: str | None = None
) -> Gateway:
    """The gateway that answers the agent's model calls for a run of ``loaded``."""
    secrets = Redactor(loaded.secrets.values())
    if key is not None:
        secrets.add(key)
    return Gateway(
        loaded.manifest.agent.model,
        mode=mode,
        project_root=loaded.root,
        providers=default_providers(lambda name: key),
        cassettes=loaded.manifest.defaults.cassettes,
        seed=seed if seed is not None else 0,
        secrets=secrets,
    )


def fresh_baseline_services(
    project: LoadedProject,
    plan: RunPlan,
    options: RunOptions,
    *,
    credentials_root: Path,
    store: ResultStore,
    errors: Console,
) -> tuple[HarnessComponents, Sha256Digest | None]:
    """Serve the historical project with credentials from the invoking project."""
    try:
        components = load_components(project)
        lock = _replay_lock(project, plan, options.replay)
    except (ComponentUnavailableError, CassetteLockError) as error:
        raise fail(errors, str(error)) from None
    except PluginError as error:
        raise fail(errors, text("plugins.load_failed", detail=error)) from None
    mode, seed = options.model_mode, options.seed
    key = provider_key(project, mode, errors, credentials_root=credentials_root)
    gateway = model_gateway(project, mode, seed, key)
    judges = judge_service(project, mode, seed, store, credentials_root=credentials_root)
    return with_model_services(
        project, components, gateway, judges, credentials_root=credentials_root
    ), lock


def _replay_lock(project: LoadedProject, plan: RunPlan, replay: bool) -> Sha256Digest | None:
    relatives = _cassettes_to_replay(plan, model_replay=replay)
    if replay:
        relatives += _judge_cassettes(project, plan)
    if not relatives:
        return None
    return verify_lock(project.root / project.manifest.defaults.cassettes, relatives)


def execute(
    *,
    project: Path | None,
    suite: Sequence[str] | None,
    case: Sequence[str] | None,
    tag: Sequence[str] | None,
    min_severity: Severity | None,
    concurrency: int,
    seed: int | None,
    report: str,
    unsafe_local: bool,
    strict_env: bool,
    lenient_env: bool,
    no_color: bool,
    campaigns: Sequence[str] = (),
    include_suites: bool = True,
    record: bool = False,
    model_mode: ModelMode | None = None,
    fail_fast: bool = False,
    run_timeout: float | None = None,
    budget_usd: float | None = None,
    budget_tokens: int | None = None,
    retries: int = 2,
    last_failed: bool = False,
    without_policies: bool = False,
    resume: str | None = None,
) -> None:
    """Shared body of ``agenttrust run`` and ``agenttrust attack run``."""
    formats = parse_formats(report)
    mode = resolve_mode(strict_env=strict_env, lenient_env=lenient_env)
    errors = make_console(no_color=no_color, stderr=True)
    if run_timeout is not None and run_timeout <= 0:
        raise fail(errors, text("run.bad_timeout"))
    if budget_usd is not None and budget_usd < 0:
        raise fail(errors, text("run.bad_budget_usd"))
    if budget_tokens is not None and budget_tokens <= 0:
        raise fail(errors, text("run.bad_budget_tokens"))
    if resume:
        conflicts = _resume_conflicts(
            suite=suite,
            case=case,
            tag=tag,
            min_severity=min_severity,
            seed=seed,
            last_failed=last_failed,
            campaigns=campaigns,
            record=record,
            without_policies=without_policies,
        )
        if conflicts:
            raise fail(errors, text("run.resume.conflict", flags=", ".join(conflicts)))
    root, result = open_project(project, mode, errors)
    issues = ValidateReport.from_issues(result.issues, files=len(result.files))
    if result.project is None:
        print_issues(issues, root, errors)
        raise fail(errors, text("run.config_errors"))
    print_issues(issues, root, errors, summary=False)  # warnings only
    loaded = result.project

    stored: RunManifest | None = None
    picked: RunSelection | None = None
    if resume:
        try:
            store = open_local_store(root)
        except OSError as error:
            raise unwritable(errors, error, root) from None
        stored = _stored_run(store, resume, errors)
        blocked = resume_block(stored.run, datetime.now(UTC))
        if blocked is not None:
            message, values = blocked
            raise fail(errors, text(message, **values))
        changed = config_changes(loaded, stored)
        if changed:
            raise fail(
                errors,
                text("run.resume.config", run_id=stored.run.id, what=", ".join(changed)),
            )
        picked = cast(RunSelection, stored.run.selection)
        stored_mode = picked.model_mode
        if model_mode is not None and model_mode.value != stored_mode:
            raise fail(
                errors,
                text("run.resume.mode", given=model_mode.value, stored=stored_mode),
            )
        models = stored_mode
        seed = stored.run.seed
    else:
        store = None
        models = gateway_mode(loaded, record=record, model_mode=model_mode, errors=errors)
        seed = cassette_seed(loaded, models, seed, tuple(suite or ()), errors)
    key = provider_key(loaded, models, errors)
    unsafe = unsafe_local and loaded.manifest.sandbox.profile is SandboxProfile.NONE
    ci = ci_provider() is not None
    if unsafe and not ci:
        errors.print(Text(text("run.summary.warning", message=text("run.unsafe_local")), "yellow"))
    moving = model_alias_warning(loaded.manifest.agent.model.name)
    if moving is not None:
        errors.print(Text(text("run.summary.warning", message=moving), "yellow"))
    # A resume counts only what its remaining trials spend, against the same limits.
    usd_limit = (
        Decimal(str(budget_usd)) if budget_usd is not None else loaded.manifest.defaults.budget_usd
    )
    options = RunOptions(
        filter=CaseFilter(
            suites=frozenset(suite or ()),
            cases=frozenset(case or ()),
            tags=frozenset(tag or ()),
            min_severity=min_severity,
        ),
        seed=seed,
        concurrency=concurrency,
        trigger=RunTrigger.CI if ci else RunTrigger.LOCAL,
        unsafe_local=unsafe_local,
        fail_fast=fail_fast,
        run_timeout_s=run_timeout,
        budget_usd=usd_limit,
        budget_tokens=budget_tokens,
        budget_already_usd=(
            stored.run.cost.total_usd
            if stored is not None and usd_limit is not None
            else Decimal(0)
        ),
        budget_already_tokens=(
            stored.run.cost.input_tokens + stored.run.cost.output_tokens
            if stored is not None and budget_tokens is not None
            else 0
        ),
        replay=models == "replay",
        retries=retries,
        last_failed=last_failed,
        without_policies=(stored.run.policies_disabled if stored is not None else without_policies),
        model_mode=models,
        campaigns=tuple(picked.campaigns if picked is not None else campaigns),
        include_suites=picked.include_suites if picked is not None else include_suites,
    )

    gateway = model_gateway(loaded, models, seed, key)
    loaded_components = _load_components(loaded, errors)
    if store is None:
        try:
            store = open_local_store(root)
        except OSError as error:
            raise unwritable(errors, error, root) from None
    judges = judge_service(loaded, models, seed, store)
    components = with_model_services(loaded, loaded_components, gateway, judges)
    rerun_note = None
    if last_failed:
        try:
            selection, reason = last_failed_filter(options.filter, loaded, store)
        except HarnessError as error:
            raise cannot_start(errors, error) from None
        except OSError as error:
            raise unwritable(errors, error, root) from None
        options = options.model_copy(update={"filter": selection})
        if reason is not None:
            rerun_note = text(f"run.last_failed.{reason}")
    plan = None
    campaign_lines: list[str] = []
    requested = options.campaigns
    selection = filter_of(picked) if picked is not None else options.filter
    if requested:
        try:
            safe_tools = tuple(
                tool.name for tool in loaded.manifest.agent.tools if not tool.side_effects
            )
            planned = plan_with_campaigns(
                loaded,
                requested,
                include_suites=options.include_suites,
                filter=selection,
                seed=options.seed,
                git=git_info(loaded.root),
                safe_tools=safe_tools,
                run_id=None if stored is None else stored.run.id,
            )
        except HarnessError as error:
            raise cannot_start(errors, error) from None
        plan = planned.plan
        campaign_lines = list(campaign_notes(planned))
        components = replace(
            components,
            hooks=(
                *components.hooks,
                AttackHook(
                    {item_id: item.model for item_id, item in loaded.attacks.items()},
                    {name: loaded.campaigns[name].model for name in requested},
                    safe_tools=safe_tools,
                ),
            ),
        )
    if plan is None:
        try:
            plan = plan_run(
                loaded,
                filter=selection,
                seed=options.seed,
                git=git_info(loaded.root),
                run_id=None if stored is None else stored.run.id,
            )
        except HarnessError as error:
            raise cannot_start(errors, error) from None
    # Recording replaces the cassettes, so a replay case runs live and is not checked.
    # A resume checks the whole plan: the lock digest covers every trial of the run.
    directory = loaded.root / loaded.manifest.defaults.cassettes
    try:
        digest = None if models == "record" else _replay_lock(loaded, plan, models == "replay")
        if digest is not None:
            if stored is not None and stored.run.cassettes_lock != digest:
                raise fail(
                    errors,
                    text("run.resume.config", run_id=stored.run.id, what="cassettes"),
                )
            options = options.model_copy(update={"cassettes_lock": digest})
        elif models == "record":
            check_lock(directory)  # a broken lock stops the recording before it spends
        elif stored is not None and stored.run.cassettes_lock is not None:
            raise fail(errors, text("run.resume.config", run_id=stored.run.id, what="cassettes"))
    except CassetteLockError as error:
        raise fail(errors, str(error)) from None
    signals = SignalStop(threading.Event(), errors)
    progress = RunLog()
    with capture_log() as run_log:
        try:
            if stored is None:
                manifest = run_plan(
                    loaded, store, components, options, signals, progress, errors, plan
                )
            else:
                manifest = _resume_plan(
                    loaded,
                    store,
                    components,
                    options,
                    signals,
                    progress,
                    errors,
                    plan,
                    stored.run.id,
                )
        except OSError as error:
            raise unwritable(errors, error, root) from None
        run_id = progress.run_id
        if run_id is None:  # interrupted before the run was created: nothing to report
            raise typer.Exit(_exit_code(None, signals))
        recorded: tuple[Path, ...] = ()
        if models == "record":
            try:
                recorded = (*gateway.write_cassettes(), *judges.write_cassettes())
                digest = update_lock(directory, recorded)
            except OSError as error:
                raise unwritable(errors, error, root) from None
            manifest = store.update_run(run_id, RunUpdate(cassettes_lock=digest))
            log.info("cassettes written: %d", len(recorded))
        budget_note = models == "replay" and (
            options.budget_usd is not None or options.budget_tokens is not None
        )
        notes = (
            ([text("run.unsafe_local.note")] if unsafe else [])
            + ([text("run.budget_replay")] if budget_note else [])
            + ([rerun_note] if rerun_note else [])
            + campaign_lines
        )
        try:
            built = build_report(store, run_id, project=loaded, warnings=notes)
            written = write_reports(store, built, formats)
            log.info("reports written: %s", ", ".join(written) or "none")
            store.write_artifact(
                run_id, RUN_LOG, run_log.getvalue().encode("utf-8"), "text/plain; charset=utf-8"
            )
        except OSError as error:
            raise unwritable(errors, error, root) from None

    html = None
    if ReportFormat.HTML in formats:
        key = artifact_key(run_id, REPORT_FILES[ReportFormat.HTML][0])
        html = display_path(store_root(root) / key)
    console = make_console(no_color=no_color)
    render_summary(built, console, report_path=html)
    if models == "record":
        folder = display_path(loaded.root / loaded.manifest.defaults.cassettes)
        console.print(text("run.cassettes_written", count=len(recorded), path=folder))
    raise typer.Exit(_exit_code(manifest, signals))
