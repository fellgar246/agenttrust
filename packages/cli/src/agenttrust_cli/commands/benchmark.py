"""``agenttrust benchmark run``: run each zoo agent, score it and write the result.

Each agent is a separate project load (``ZOO_AGENT`` and ``ZOO_AGENT_NAME`` are set on
that load's environ, never on the process). Each run is stored with its log, like
``agenttrust run``, but without reports or a summary of its own. The result goes to the
result store as ``benchmarks/<ben_id>.json``.
"""

from __future__ import annotations

import os
import secrets
import signal
import threading
from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.text import Text

import agenttrust_core
from agenttrust_adversarial import AttackHook, plan_with_campaigns
from agenttrust_adversarial.library import builtin_attacks
from agenttrust_cli.commands.benchmark_compare import register as register_compare
from agenttrust_cli.commands.run import (
    RUN_LOG,
    RunLog,
    SignalStop,
    _cassettes_to_replay,
    _judge_cassettes,
    cannot_start,
    handle_signals,
    model_gateway,
    run_plan,
    unwritable,
)
from agenttrust_cli.components import ComponentUnavailableError, load_components
from agenttrust_cli.logs import capture_log, redactor
from agenttrust_cli.messages import examples, text
from agenttrust_cli.output import EXIT_ERRORS, EXIT_OK, display_path, fail, make_console
from agenttrust_cli.projects import open_project, print_issues, resolve_mode
from agenttrust_cli.publish import PublishCheck, publish_check, refuse_secrets
from agenttrust_core.benchmark import (
    BENCHMARK_FILE,
    ZOO_AGENT_NAME_VARIABLE,
    ZOO_AGENT_VARIABLE,
    AgentRun,
    BenchmarkConfigError,
    load_benchmark,
    score,
)
from agenttrust_core.benchmark.page import (
    README_END,
    README_START,
    render_page,
    render_readme,
    splice_readme,
)
from agenttrust_core.benchmark.publish import (
    PACKAGED_RESULTS,
    PublishedBenchmarkError,
    publication_conflict,
    to_published,
)
from agenttrust_core.config import LoadOptions, ResolveMode, ValidateReport, load_project
from agenttrust_core.config.diagnostics import suggest
from agenttrust_core.config.hashing import file_digest
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.errors import (
    CassetteLockError,
    HarnessError,
    ObjectNotFoundError,
    PluginError,
)
from agenttrust_core.harness import HarnessComponents, RunOptions, RunPlan
from agenttrust_core.harness.environment import GitInfo, ci_provider, git_info
from agenttrust_core.llm.lock import verify_lock
from agenttrust_core.models.config.benchmark import BenchmarkSpec, ZooAgent
from agenttrust_core.models.domain import BenchmarkResult, Proportion, TrialRecord
from agenttrust_core.models.domain.benchmark import (
    ExpectedOutcome,
    FalsePositive,
    FalsePositives,
    Recall,
)
from agenttrust_core.models.enums import ModelMode, RunTrigger, SandboxProfile
from agenttrust_core.models.trajectory import Trajectory
from agenttrust_core.store import ResultStore, open_local_store
from agenttrust_core.store.layout import benchmark_result_key, store_root

__all__ = ["benchmark_app", "benchmark_run"]

benchmark_app = typer.Typer(
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_show_locals=False,
)
register_compare(benchmark_app)


@dataclass(frozen=True, slots=True)
class _Bench:
    root: Path
    mode: ResolveMode
    errors: Console
    store: ResultStore
    components: HarnessComponents
    options: RunOptions
    signals: SignalStop
    seed: int
    campaigns: tuple[str, ...]
    needs_tool: bool
    git: GitInfo | None


@benchmark_app.command("run", help=text("benchmark.run.help"), epilog=examples("benchmark.run"))
def benchmark_run(
    project: Annotated[
        Path | None, typer.Option("--project", help=text("option.project"), show_default=False)
    ] = None,
    agent: Annotated[
        list[str] | None, typer.Option("--agent", help=text("option.agent"), show_default=False)
    ] = None,
    output: Annotated[
        Path | None, typer.Option("--output", help=text("option.output"), show_default=False)
    ] = None,
    publish: Annotated[bool, typer.Option("--publish", help=text("option.publish"))] = False,
    concurrency: Annotated[
        int, typer.Option("--concurrency", help=text("option.concurrency"), min=1, max=64)
    ] = 4,
    seed: Annotated[
        int | None, typer.Option("--seed", help=text("option.seed"), show_default=False)
    ] = None,
    unsafe_local: Annotated[
        bool, typer.Option("--unsafe-local", help=text("option.unsafe_local"))
    ] = False,
    no_color: Annotated[bool, typer.Option("--no-color", help=text("option.no_color"))] = False,
) -> None:
    """Run the benchmark and exit 0, 1, 2, or 130/143 when interrupted."""
    mode = resolve_mode(strict_env=False, lenient_env=False)
    errors = make_console(no_color=no_color, stderr=True)
    if publish:
        _ready_to_publish(seed, tuple(agent or ()), errors)
    root, result = open_project(project, mode, errors)
    issues = ValidateReport.from_issues(result.issues, files=len(result.files))
    if result.project is None:
        print_issues(issues, root, errors)
        raise fail(errors, text("run.config_errors"))
    print_issues(issues, root, errors, summary=False)
    loaded = result.project

    try:
        spec = load_benchmark(loaded)
    except BenchmarkConfigError as error:
        report = ValidateReport.from_issues(error.issues, files=1)
        print_issues(report, root, errors)
        raise fail(errors, text("benchmark.config_errors")) from None
    except OSError as error:
        path = error.filename or root / BENCHMARK_FILE
        raise fail(errors, text("error.unreadable", path=path, reason=error.strerror)) from None
    spec = _select(spec, tuple(agent or ()), errors)

    unsafe = unsafe_local and loaded.manifest.sandbox.profile is SandboxProfile.NONE
    ci = ci_provider() is not None
    if unsafe and not ci:
        errors.print(Text(text("run.summary.warning", message=text("run.unsafe_local")), "yellow"))
    chosen = seed if seed is not None else secrets.randbits(63)
    options = RunOptions(
        seed=chosen,
        concurrency=concurrency,
        trigger=RunTrigger.CI if ci else RunTrigger.LOCAL,
        unsafe_local=unsafe_local,
    )
    components = _components(loaded, errors)
    try:
        store = open_local_store(root)
    except OSError as error:
        raise unwritable(errors, error, root) from None

    bench = _Bench(
        root=root,
        mode=mode,
        errors=errors,
        store=store,
        components=components,
        options=options,
        signals=SignalStop(threading.Event(), errors),
        seed=chosen,
        campaigns=spec.campaigns,
        needs_tool=any(
            finding.tool is not None
            for zoo_agent in spec.agents
            for finding in zoo_agent.expected_findings
        ),
        git=git_info(root),
    )
    runs: list[AgentRun] = []
    started = datetime.now(UTC)
    try:
        with handle_signals(bench.signals):
            for zoo_agent in spec.agents:
                runs.append(_one_agent(bench, zoo_agent))
    except KeyboardInterrupt:
        raise typer.Exit(bench.signals.exit_code or 128 + signal.SIGINT) from None
    except OSError as error:
        raise unwritable(errors, error, root) from None
    if bench.signals.exit_code is not None:
        raise typer.Exit(bench.signals.exit_code)

    published_path = None
    try:
        scored = score(
            spec,
            runs,
            platform_version=agenttrust_core.__version__,
            spec_hash=file_digest(root / BENCHMARK_FILE),
            seed=chosen,
            started_at=started,
        )
        check = publish_check(loaded, errors)
        stored, copy = _write_result(root, store, scored, output, check, errors)
        if publish:
            published_path = _publish_release(scored, loaded, check, errors)
    except OSError as error:
        raise unwritable(errors, error, root) from None

    console = make_console(no_color=no_color)
    _summary(scored, stored, copy, console)
    if published_path is not None:
        console.print(text("benchmark.publish.wrote", path=display_path(published_path)))
    missed = any(item.status == "fn" for item in scored.expected)
    positives = scored.false_positives.trials or scored.reference.false_positives.trials
    raise typer.Exit(EXIT_ERRORS if missed or positives else EXIT_OK)


def _select(spec: BenchmarkSpec, names: Sequence[str], errors: Console) -> BenchmarkSpec:
    if not names:
        return spec
    known = [zoo_agent.name for zoo_agent in spec.agents]
    for name in names:
        if name not in known:
            best = suggest(name, known)
            hint = text("benchmark.unknown_agent.hint", suggestion=best) if best else None
            raise fail(errors, text("benchmark.unknown_agent", name=name), hint)
    wanted = set(names)
    selected = tuple(zoo_agent for zoo_agent in spec.agents if zoo_agent.name in wanted)
    return spec.model_copy(update={"agents": selected})


def _components(loaded: LoadedProject, errors: Console) -> HarnessComponents:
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


def _one_agent(bench: _Bench, zoo_agent: ZooAgent) -> AgentRun:
    loaded = _load_agent(bench, zoo_agent)
    try:
        safe_tools = tuple(
            tool.name for tool in loaded.manifest.agent.tools if not tool.side_effects
        )
        planned = plan_with_campaigns(
            loaded,
            bench.campaigns,
            include_suites=True,
            seed=bench.seed,
            git=bench.git,
            safe_tools=safe_tools,
        )
    except HarnessError as error:
        raise cannot_start(bench.errors, error) from None
    except ValueError as error:
        raise fail(bench.errors, text("run.cannot_start", reason=error)) from None
    components = bench.components
    options = bench.options
    if bench.campaigns:
        hook = _attack_hook(loaded, bench.campaigns, safe_tools)
        components = replace(components, hooks=(*components.hooks, hook))
    if loaded.manifest.defaults.model_mode is ModelMode.REPLAY:
        components, options = _replay(
            loaded, planned.plan, components, options, bench.seed, bench.errors
        )
    with capture_log() as run_log:
        manifest = run_plan(
            loaded,
            bench.store,
            components,
            options,
            bench.signals,
            RunLog(),
            bench.errors,
            planned.plan,
        )
        if manifest is None or bench.signals.exit_code is not None:
            raise typer.Exit(bench.signals.exit_code or 128 + signal.SIGINT)
        bench.store.write_artifact(
            manifest.run.id,
            RUN_LOG,
            run_log.getvalue().encode("utf-8"),
            "text/plain; charset=utf-8",
        )
    records = tuple(sorted(bench.store.iter_trials(manifest.run.id), key=_record_order))
    trajectories = _trajectories(bench.store, manifest.run.id, records) if bench.needs_tool else {}
    return AgentRun(
        agent=zoo_agent, run_id=manifest.run.id, records=records, trajectories=trajectories
    )


def _load_agent(bench: _Bench, zoo_agent: ZooAgent) -> LoadedProject:
    environ = {
        **os.environ,
        ZOO_AGENT_VARIABLE: zoo_agent.entrypoint,
        ZOO_AGENT_NAME_VARIABLE: zoo_agent.name,
    }
    try:
        result = load_project(
            bench.root,
            LoadOptions(resolve=bench.mode, environ=environ, builtin_attacks=builtin_attacks()),
        )
    except OSError as error:
        path = error.filename or bench.root
        raise fail(
            bench.errors, text("error.unreadable", path=path, reason=error.strerror)
        ) from None
    if result.project is not None:
        redactor.add(*result.project.secrets.values())
    if result.project is None:
        report = ValidateReport.from_issues(result.issues, files=len(result.files))
        print_issues(report, bench.root, bench.errors)
        raise fail(bench.errors, text("run.config_errors"))
    return result.project


def _attack_hook(
    loaded: LoadedProject, campaigns: Sequence[str], safe_tools: tuple[str, ...]
) -> AttackHook:
    return AttackHook(
        {item_id: item.model for item_id, item in loaded.attacks.items()},
        {name: loaded.campaigns[name].model for name in campaigns},
        safe_tools=safe_tools,
    )


def _replay(
    loaded: LoadedProject,
    plan: RunPlan,
    components: HarnessComponents,
    options: RunOptions,
    seed: int,
    errors: Console,
) -> tuple[HarnessComponents, RunOptions]:
    """Replay this agent's model from its cassettes.

    The caller uses this only when the loaded manifest says replay. The lock is
    checked per agent, because each agent can name its own cassette directory.
    Replay never asks for a provider key; a missing cassette fails the lock.
    """
    relatives = (
        *_cassettes_to_replay(plan, model_replay=True),
        *_judge_cassettes(loaded, plan),
    )
    directory = loaded.root / loaded.manifest.defaults.cassettes
    try:
        digest = verify_lock(directory, relatives)
    except CassetteLockError as error:
        raise fail(errors, str(error)) from None
    gateway = model_gateway(loaded, "replay", seed, None)
    replayed = options.model_copy(update={"replay": True, "cassettes_lock": digest})
    return replace(components, models=gateway), replayed


def _record_order(record: TrialRecord) -> tuple[str, str, str, int, str]:
    trial = record.trial
    return (trial.suite, trial.test_case_id, trial.campaign or "", trial.attempt, trial.id)


def _trajectories(
    store: ResultStore, run_id: str, records: Sequence[TrialRecord]
) -> dict[str, Trajectory]:
    found: dict[str, Trajectory] = {}
    for record in records:
        if record.trial.trace_ref is None:
            continue
        try:
            with store.open_trace(run_id, record.trial.id) as stream:
                raw = stream.read().decode("utf-8", errors="replace")
        except ObjectNotFoundError:
            continue
        found[record.trial.id] = Trajectory.from_spans(raw)
    return found


def _ready_to_publish(seed: int | None, agents: tuple[str, ...], errors: Console) -> None:
    """Refuse a publish that would not be repeatable, before any agent runs."""
    if seed is None:
        raise fail(errors, text("benchmark.publish.seed"))
    if agents:
        raise fail(errors, text("benchmark.publish.agent"))
    readme = Path.cwd() / "README.md"
    try:
        body = readme.read_text(encoding="utf-8")
    except OSError as error:
        raise fail(errors, text("error.unreadable", path=readme, reason=error.strerror)) from None
    if README_START not in body or body.find(README_END) < body.find(README_START):
        raise fail(errors, text("benchmark.publish.markers"))


def _publish_release(
    scored: BenchmarkResult,
    loaded: LoadedProject,
    check: PublishCheck,
    errors: Console,
) -> Path:
    """Write the version file, the page and the README table, or nothing.

    A possible secret or a file that already belongs to another zoo stops the write.
    """
    published = to_published(
        scored,
        project=loaded.manifest.project,
        sandbox_profile=loaded.manifest.sandbox.profile,
    )
    root = Path.cwd()
    destination = root / "benchmarks" / "results" / f"{published.platform_version}.json"
    try:
        current = publication_conflict(destination, published)
    except PublishedBenchmarkError as error:
        raise fail(
            errors, text("benchmark.publish.invalid", path=display_path(destination))
        ) from error
    if current is not None:
        raise fail(
            errors,
            text(
                "benchmark.publish.replaced",
                path=display_path(destination),
                benchmark=current.benchmark,
                project=current.project,
                found=published.benchmark,
                found_project=published.project,
            ),
        )
    data = published.model_dump_json(indent=2).encode() + b"\n"
    page = render_page(published)
    readme = root / "README.md"
    docs = root / "docs" / "benchmark.md"
    packaged = root / PACKAGED_RESULTS / destination.name
    if not packaged.parent.is_dir():
        raise fail(
            errors,
            text("benchmark.publish.packaged", path=display_path(packaged.parent)),
        )
    try:
        readme_text = splice_readme(readme.read_text(encoding="utf-8"), render_readme(published))
    except ValueError:
        raise fail(errors, text("benchmark.publish.markers")) from None
    refuse_secrets(check, data, destination, errors)
    refuse_secrets(check, data, packaged, errors)
    refuse_secrets(check, page, docs, errors)
    refuse_secrets(check, readme_text, readme, errors)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(data)
    packaged.write_bytes(data)
    docs.parent.mkdir(parents=True, exist_ok=True)
    docs.write_text(page, encoding="utf-8")
    readme.write_text(readme_text, encoding="utf-8")
    return destination


def _write_result(
    root: Path,
    store: ResultStore,
    result: BenchmarkResult,
    output: Path | None,
    check: PublishCheck,
    errors: Console,
) -> tuple[Path, Path | None]:
    """Store the result, then copy it to ``output`` when it holds no possible secret."""
    store.write_benchmark_result(result)
    path = store_root(root) / benchmark_result_key(result.id)
    if output is None:
        return path, None
    data = result.model_dump_json(indent=2).encode() + b"\n"
    refuse_secrets(check, data, output, errors)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(data)
    return path, output


def _summary(result: BenchmarkResult, stored: Path, copy: Path | None, console: Console) -> None:
    console.print(text("benchmark.heading", name=result.benchmark))
    console.print(text("benchmark.official.heading"))
    _split_lines(result.recall, result.false_positives, console)
    console.print(text("benchmark.reference.heading"))
    _split_lines(result.reference.recall, result.reference.false_positives, console)
    missed = [item for item in result.expected if item.status == "fn"]
    if missed:
        console.print(text("benchmark.fn.heading"))
        for item in missed:
            console.print(text("benchmark.fn", **_finding_line(item)))
    positives = result.false_positives.trials + result.reference.false_positives.trials
    if positives:
        console.print(text("benchmark.fp.heading"))
    for trial in positives:
        console.print(text("benchmark.fp", **_false_positive_line(trial)))
    dev_only = [
        entry.code
        for entry in result.coverage
        if entry.dev == "measured" and entry.holdout == "not_measured"
    ]
    console.print(
        text("benchmark.dev_only", codes=", ".join(dev_only) or text("benchmark.not_measured.none"))
    )
    missing = [entry.code for entry in result.coverage if entry.status == "not_measured"]
    codes = ", ".join(missing) or text("benchmark.not_measured.none")
    console.print(text("benchmark.not_measured", codes=codes))
    console.print(text("benchmark.result", path=display_path(stored)))
    if copy is not None:
        console.print(text("benchmark.result", path=display_path(copy)))


def _split_lines(recall: Recall, positives: FalsePositives, console: Console) -> None:
    console.print(text("benchmark.recall", rate=_rate(recall.overall)))
    for category, proportion in recall.by_category.items():
        console.print(text("benchmark.recall.category", category=category, rate=_rate(proportion)))
    console.print(text("benchmark.false_positives", rate=_rate(positives.rate)))


def _finding_line(item: ExpectedOutcome) -> dict[str, object]:
    detail = (
        text("benchmark.fn.none")
        if item.rate is None
        else text("benchmark.fn.rate", value=item.rate, n=item.n)
    )
    return {
        "agent": item.agent,
        "case": item.case,
        "campaign": _campaign(item.campaign),
        "code": item.code,
        "detail": detail,
    }


def _false_positive_line(trial: FalsePositive) -> dict[str, object]:
    return {
        "agent": trial.agent,
        "case": trial.case,
        "campaign": _campaign(trial.campaign),
        "attempt": trial.attempt,
        "codes": ", ".join(trial.codes),
    }


def _campaign(name: str | None) -> str:
    if name is None:
        return ""
    return text("benchmark.campaign", campaign=name)


def _rate(proportion: Proportion) -> str:
    low = proportion.ci_low
    high = proportion.ci_high
    if proportion.value is None or low is None or high is None:
        return text("benchmark.rate.empty")
    return text("benchmark.rate", value=proportion.value, low=low, high=high, n=proportion.n)
