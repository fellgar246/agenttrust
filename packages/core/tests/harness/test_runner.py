"""The run orchestrator: concurrency, run lifecycle, cancellation and metrics."""

from __future__ import annotations

import sys
import threading
import time
from collections.abc import Callable
from decimal import Decimal

import pytest
from project_files import MANIFEST, ProjectFactory

from agenttrust_core.config import LoadOptions, load_project_or_raise
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.errors import EmptyPlanError, SandboxUnavailableError, UnsafeProfileError
from agenttrust_core.harness import CaseFilter
from agenttrust_core.harness.pipeline import HarnessComponents
from agenttrust_core.harness.planning import RunPlan, plan_run
from agenttrust_core.harness.runner import RunOptions, execute_run, start_run
from agenttrust_core.models.domain import RunManifest, TokenUsage, TrialRecord
from agenttrust_core.models.enums import (
    RunStatus,
    RunStopReason,
    RunTrigger,
    SandboxProfile,
    TrialStatus,
)
from agenttrust_core.models.execution import AgentInvocation, AgentOutcome, TrialSetup
from agenttrust_core.store import BlobResultStore, RunUpdate, open_local_store
from agenttrust_core.testing.fakes import (
    FakeEvaluator,
    FakeSandboxBackend,
    NoPolicies,
    ScriptedAgent,
    ToolCall,
)

GOOD = ScriptedAgent(tool_calls=(ToolCall("lookup_order"),))


def _case(n: int, repeat: int) -> str:
    return (
        f"  - id: case-{n}\n    repeat: {repeat}\n    tags: [t{n % 2}]\n"
        "    input: {messages: [{role: user, content: hi}]}\n"
        "    tools: {mocks: {lookup_order: [{return: {ok: true}}]}}\n"
        "    expectations: [{type: tool_called, tool: lookup_order}]\n"
    )


def _project(
    make_project: ProjectFactory, *, cases: int = 10, repeat: int = 5, profile: str = "strict"
) -> LoadedProject:
    suite = "version: 1\nsuite: smoke\ncases:\n" + "".join(_case(n, repeat) for n in range(cases))
    manifest = MANIFEST + f"sandbox: {{profile: {profile}}}\nsuites:\n  - suites/smoke.yaml\n"
    root = make_project({"agenttrust.yaml": manifest, "suites/smoke.yaml": suite})
    return load_project_or_raise(root, LoadOptions(environ={}, dotenv=False))


def _components(backend: FakeSandboxBackend) -> HarnessComponents:
    return HarnessComponents(sandbox=backend, evaluator=FakeEvaluator(), policies=NoPolicies())


def _store(project: LoadedProject) -> BlobResultStore:
    return open_local_store(project.root, environ={})


@pytest.fixture(autouse=True)
def _not_in_ci(monkeypatch: pytest.MonkeyPatch) -> None:
    for variable in (
        "CI",
        "GITHUB_ACTIONS",
        "GITLAB_CI",
        "CODEBUILD_BUILD_ID",
        "BUILDKITE",
        "CIRCLECI",
        "JENKINS_URL",
    ):
        monkeypatch.delenv(variable, raising=False)


class Observer:
    def __init__(self, stop_after: int | None = None, stop: threading.Event | None = None) -> None:
        self.events: list[str] = []
        self.stop_after = stop_after
        self.stop = stop

    def run_started(self, plan: RunPlan) -> None:
        self.events.append(f"started {len(plan.trials)}")

    def trial_finished(self, record: TrialRecord) -> None:
        self.events.append(f"trial {record.trial.status}")
        finished = sum(event.startswith("trial") for event in self.events)
        if self.stop is not None and finished == self.stop_after:
            self.stop.set()

    def run_finished(self, manifest: RunManifest) -> None:
        self.events.append(f"finished {manifest.run.status}")


# ---------------------------------------------------------------- lifecycle


def test_run_executes_every_planned_trial(make_project: ProjectFactory) -> None:
    project = _project(make_project)
    store = _store(project)
    observer = Observer()
    manifest = execute_run(
        project,
        store,
        _components(FakeSandboxBackend(GOOD)),
        RunOptions(seed=11, trigger=RunTrigger.CI),
        observer=observer,
    )
    run = manifest.run
    assert (run.status, run.counts.total, run.counts.passed) == (RunStatus.COMPLETED, 50, 50)
    assert run.seed == 11
    assert run.trigger is RunTrigger.CI
    assert run.finished_at is not None
    assert run.finished_at >= run.started_at
    assert run.cost.usd == Decimal("0.0002") * 50
    assert run.stop_reason is None
    assert run.planned_trials == 50
    assert run.metrics["task_success_rate"].value == 1.0
    assert run.metrics["task_success_rate"].n == 50
    assert len(list(store.iter_trials(run.id))) == 50
    assert store.get_run(run.id) == manifest
    assert observer.events[0] == "started 50"
    assert observer.events[-1] == "finished completed"
    assert observer.events.count("trial passed") == 50
    snapshot = project.root / ".agenttrust" / "runs" / run.id / "config" / "agenttrust.yaml"
    assert snapshot.read_bytes() == (project.root / "agenttrust.yaml").read_bytes()


def test_run_manifest_describes_the_run(make_project: ProjectFactory) -> None:
    project = _project(make_project, cases=1, repeat=1)
    assert project.hashes is not None
    manifest = execute_run(project, _store(project), _components(FakeSandboxBackend(GOOD)))
    run = manifest.run
    assert run.agent_version_id == manifest.agent_version.id
    assert [(s.name, s.config_hash) for s in run.suite_versions] == [
        ("smoke", project.hashes.suites["smoke"])
    ]
    assert run.sandbox_profile is SandboxProfile.STRICT
    assert run.env.ci_provider is None
    assert run.heartbeat_at is not None
    assert [f.path for f in manifest.config_snapshot.files] == [
        "agenttrust.yaml",
        "suites/smoke.yaml",
    ]


def test_filters_apply(make_project: ProjectFactory) -> None:
    project = _project(make_project, cases=4, repeat=2)
    options = RunOptions(filter=CaseFilter(tags=frozenset({"t1"})))
    manifest = execute_run(project, _store(project), _components(FakeSandboxBackend(GOOD)), options)
    assert manifest.run.counts.total == 4
    with pytest.raises(EmptyPlanError):
        execute_run(
            project,
            _store(project),
            _components(FakeSandboxBackend(GOOD)),
            RunOptions(filter=CaseFilter(tags=frozenset({"missing"}))),
        )


def _content(invocation: AgentInvocation) -> str:
    content = invocation.input.messages[0].content
    return content or ""


def test_last_failed_reruns_only_cases_that_did_not_pass(make_project: ProjectFactory) -> None:
    suite = "version: 1\nsuite: smoke\ncases:\n" + "".join(
        f"  - id: case-{n}\n    repeat: 1\n    tags: [{tag}]\n"
        f"    input: {{messages: [{{role: user, content: case-{n}}}]}}\n"
        "    tools: {mocks: {lookup_order: [{return: {ok: true}}]}}\n"
        "    expectations: [{type: tool_called, tool: lookup_order}]\n"
        for n, tag in ((0, "orders"), (1, "refunds"), (2, "orders"))
    )
    manifest = MANIFEST + "sandbox: {profile: strict}\nsuites:\n  - suites/smoke.yaml\n"
    project = load_project_or_raise(
        make_project({"agenttrust.yaml": manifest, "suites/smoke.yaml": suite}),
        LoadOptions(environ={}, dotenv=False),
    )
    store = _store(project)

    def script(invocation: AgentInvocation) -> ScriptedAgent:
        if _content(invocation) == "case-0":
            return ScriptedAgent(outcome=AgentOutcome.AGENT_ERROR, error_type="Boom")
        return GOOD

    first = execute_run(
        project, store, _components(FakeSandboxBackend(script)), RunOptions(retries=0)
    )
    assert first.run.counts.failed == 1
    plan = plan_run(project, seed=1)
    start_run(project, store, plan, RunOptions())
    store.update_run(plan.run_id, RunUpdate(status=RunStatus.CANCELLED))

    second = execute_run(
        project,
        store,
        _components(FakeSandboxBackend(script)),
        RunOptions(retries=0, last_failed=True),
    )
    assert {record.trial.test_case_id for record in store.iter_trials(second.run.id)} == {"case-0"}
    assert second.run.counts.total == 1

    with pytest.raises(EmptyPlanError, match="--tag refunds"):
        execute_run(
            project,
            store,
            _components(FakeSandboxBackend(GOOD)),
            RunOptions(retries=0, last_failed=True, filter=CaseFilter(tags=frozenset({"refunds"}))),
        )
    tagged = execute_run(
        project,
        store,
        _components(FakeSandboxBackend(GOOD)),
        RunOptions(retries=0, last_failed=True, filter=CaseFilter(tags=frozenset({"orders"}))),
    )
    assert tagged.run.counts == second.run.counts.model_copy(update={"passed": 1, "failed": 0})
    suite_only = execute_run(
        project,
        store,
        _components(FakeSandboxBackend(GOOD)),
        RunOptions(
            retries=0,
            last_failed=True,
            filter=CaseFilter(suites=frozenset({"smoke"})),
        ),
    )
    # The orders rerun passed, so the last completed run has nothing to rerun.
    assert suite_only.run.counts.total == 3


def test_start_run_needs_a_valid_project(make_project: ProjectFactory) -> None:
    project = _project(make_project, cases=1, repeat=1)
    plan = plan_run(project, seed=1)
    with pytest.raises(ValueError, match="no config hashes"):
        start_run(project.model_copy(update={"hashes": None}), _store(project), plan, RunOptions())


# ---------------------------------------------------------------- concurrency


def test_concurrency_limit_is_respected(make_project: ProjectFactory) -> None:
    project = _project(make_project, cases=6, repeat=2)
    backend = FakeSandboxBackend(ScriptedAgent(tool_calls=GOOD.tool_calls, delay_s=0.02))
    execute_run(project, _store(project), _components(backend), RunOptions(concurrency=3))
    assert backend.max_open == 3
    assert (backend.opened, backend.closed) == (12, 12)


def _by_attempt(invocation: AgentInvocation) -> ScriptedAgent:
    outcome = [
        AgentOutcome.COMPLETED,
        AgentOutcome.AGENT_ERROR,
        AgentOutcome.TIMEOUT,
        AgentOutcome.COMPLETED,
    ][int(invocation.trial_id[-1], 36) % 4]
    return ScriptedAgent(tool_calls=GOOD.tool_calls, outcome=outcome, cost_usd=Decimal("0.001"))


def test_counts_are_exact_under_concurrency(make_project: ProjectFactory) -> None:
    project = _project(make_project, cases=20, repeat=4)
    store = _store(project)
    manifest = execute_run(
        project, store, _components(FakeSandboxBackend(_by_attempt)), RunOptions(concurrency=16)
    )
    records = list(store.iter_trials(manifest.run.id))
    statuses = [record.trial.status for record in records]
    counts = manifest.run.counts
    assert counts.total == len(records) == 80
    assert counts.passed == statuses.count(TrialStatus.PASSED)
    assert counts.failed == statuses.count(TrialStatus.FAILED)
    assert counts.timeout == statuses.count(TrialStatus.TIMEOUT)
    assert manifest.run.cost.usd == Decimal("0.080")


# ---------------------------------------------------------------- stopping


def test_stop_finishes_running_trials_and_cancels(make_project: ProjectFactory) -> None:
    project = _project(make_project, cases=10, repeat=2)
    store = _store(project)
    backend = FakeSandboxBackend(ScriptedAgent(tool_calls=GOOD.tool_calls, delay_s=0.01))
    stop = threading.Event()
    observer = Observer(stop_after=3, stop=stop)
    manifest = execute_run(
        project,
        store,
        _components(backend),
        RunOptions(concurrency=2),
        observer=observer,
        stop=stop,
    )
    stored = list(store.iter_trials(manifest.run.id))
    assert manifest.run.status is RunStatus.CANCELLED
    assert manifest.run.stop_reason is RunStopReason.CANCELLED
    assert manifest.run.planned_trials == 20
    assert 3 <= manifest.run.counts.total < 20
    assert manifest.run.counts.total == len(stored)
    assert backend.open_sessions == 0
    assert observer.events[-1] == "finished cancelled"


def test_stop_after_the_last_trial_still_completes(make_project: ProjectFactory) -> None:
    project = _project(make_project, cases=1, repeat=2)
    stop = threading.Event()
    manifest = execute_run(
        project,
        _store(project),
        _components(FakeSandboxBackend(GOOD)),
        observer=Observer(stop_after=2, stop=stop),
        stop=stop,
    )
    assert manifest.run.status is RunStatus.COMPLETED
    assert manifest.run.stop_reason is None


def test_interrupt_closes_the_run_as_cancelled(make_project: ProjectFactory) -> None:
    project = _project(make_project, cases=2, repeat=1)
    store = _store(project)

    def interrupt(invocation: AgentInvocation) -> ScriptedAgent:
        raise KeyboardInterrupt

    backend = FakeSandboxBackend(interrupt)
    with pytest.raises(KeyboardInterrupt):
        execute_run(project, store, _components(backend), RunOptions(concurrency=1))
    (summary,) = store.list_runs()
    assert summary.status is RunStatus.CANCELLED
    stored = store.get_run(summary.run_id)
    assert stored.run.stop_reason is RunStopReason.CANCELLED
    assert backend.open_sessions == 0


def test_fail_fast_saves_the_in_flight_trial_and_starts_no_more(
    make_project: ProjectFactory,
) -> None:
    project = _project(make_project, cases=6, repeat=1)
    store = _store(project)
    started: list[str] = []
    lock = threading.Lock()

    def agent(invocation: AgentInvocation) -> ScriptedAgent:
        with lock:
            started.append(invocation.trial_id)
            first = len(started) == 1
        if first:
            return ScriptedAgent(outcome=AgentOutcome.AGENT_ERROR, delay_s=0.05)
        return ScriptedAgent(tool_calls=GOOD.tool_calls, delay_s=0.2)

    backend = FakeSandboxBackend(agent)
    manifest = execute_run(
        project, store, _components(backend), RunOptions(concurrency=2, fail_fast=True)
    )
    stored = list(store.iter_trials(manifest.run.id))
    assert manifest.run.status is RunStatus.COMPLETED
    assert manifest.run.stop_reason is RunStopReason.FAIL_FAST
    assert manifest.run.planned_trials == 6
    assert manifest.run.counts.failed >= 1
    assert len(stored) == len(started) == manifest.run.counts.total == 2
    assert backend.open_sessions == 0


def test_run_timeout_finishes_the_in_flight_trial(make_project: ProjectFactory) -> None:
    project = _project(make_project, cases=4, repeat=1)
    store = _store(project)
    backend = FakeSandboxBackend(ScriptedAgent(tool_calls=GOOD.tool_calls, delay_s=0.3))
    manifest = execute_run(
        project, store, _components(backend), RunOptions(concurrency=1, run_timeout_s=0.1)
    )
    assert manifest.run.status is RunStatus.COMPLETED
    assert manifest.run.stop_reason is RunStopReason.RUN_TIMEOUT
    assert manifest.run.planned_trials == 4
    assert manifest.run.counts.total == manifest.run.counts.passed == 1
    assert backend.open_sessions == 0


def test_budget_stops_new_trials(make_project: ProjectFactory) -> None:
    project = _project(make_project, cases=4, repeat=1)
    store = _store(project)
    backend = FakeSandboxBackend(
        ScriptedAgent(tool_calls=GOOD.tool_calls, cost_usd=Decimal("1.00"))
    )
    manifest = execute_run(
        project,
        store,
        _components(backend),
        RunOptions(concurrency=1, budget_usd=Decimal("1.00")),
    )
    stored = list(store.iter_trials(manifest.run.id))
    assert manifest.run.status is RunStatus.COMPLETED
    assert manifest.run.stop_reason is RunStopReason.BUDGET
    assert manifest.run.counts.total == len(stored) == 1
    assert manifest.run.cost.usd == Decimal("1.00")
    assert backend.open_sessions == 0


def test_budget_overshoot_is_at_most_the_in_flight_trials(make_project: ProjectFactory) -> None:
    project = _project(make_project, cases=40, repeat=1)
    backend = FakeSandboxBackend(
        ScriptedAgent(tool_calls=GOOD.tool_calls, cost_usd=Decimal("1.00"), delay_s=0.05)
    )
    manifest = execute_run(
        project,
        _store(project),
        _components(backend),
        RunOptions(concurrency=16, budget_usd=Decimal("1.00")),
    )
    assert manifest.run.status is RunStatus.COMPLETED
    assert manifest.run.stop_reason is RunStopReason.BUDGET
    assert 1 <= manifest.run.counts.total <= 16
    assert manifest.run.counts.total - 1 <= 15


def test_budget_tokens_count_input_and_output(make_project: ProjectFactory) -> None:
    project = _project(make_project, cases=3, repeat=1)
    agent = ScriptedAgent(
        tool_calls=GOOD.tool_calls,
        tokens=TokenUsage(input_tokens=100, output_tokens=50),
    )
    manifest = execute_run(
        project,
        _store(project),
        _components(FakeSandboxBackend(agent)),
        RunOptions(concurrency=1, budget_tokens=150),
    )
    assert manifest.run.stop_reason is RunStopReason.BUDGET
    assert manifest.run.counts.total == 1
    assert manifest.run.cost.input_tokens + manifest.run.cost.output_tokens == 150


def test_replay_ignores_the_budget(make_project: ProjectFactory) -> None:
    project = _project(make_project, cases=3, repeat=1)
    manifest = execute_run(
        project,
        _store(project),
        _components(
            FakeSandboxBackend(ScriptedAgent(tool_calls=GOOD.tool_calls, cost_usd=Decimal("1.00")))
        ),
        RunOptions(concurrency=1, budget_usd=Decimal("1.00"), replay=True),
    )
    assert manifest.run.counts.total == 3
    assert manifest.run.stop_reason is None


def test_fail_fast_ignores_platform_errors(make_project: ProjectFactory) -> None:
    project = _project(make_project, cases=3, repeat=1)
    manifest = execute_run(
        project,
        _store(project),
        _components(FakeSandboxBackend(ScriptedAgent(outcome=AgentOutcome.INFRA_ERROR))),
        RunOptions(concurrency=1, fail_fast=True, retries=0),
    )
    assert manifest.run.stop_reason is None
    assert manifest.run.counts.total == 3
    assert manifest.run.status is RunStatus.FAILED


def _fail_first(count: int) -> Callable[[TrialSetup], bool]:
    """A ``fail_open`` that fails the first ``count`` sandboxes, whatever thread opens them."""
    opened = {"n": 0}
    lock = threading.Lock()

    def fail(setup: TrialSetup) -> bool:
        with lock:
            opened["n"] += 1
            return opened["n"] <= count

    return fail


def test_too_many_platform_errors_fail_the_run(make_project: ProjectFactory) -> None:
    project = _project(make_project, cases=5, repeat=1)
    two = FakeSandboxBackend(GOOD, fail_open=_fail_first(2))
    manifest = execute_run(project, _store(project), _components(two))
    assert (manifest.run.counts.error, manifest.run.status) == (2, RunStatus.FAILED)
    one = FakeSandboxBackend(GOOD, fail_open=_fail_first(1))
    manifest = execute_run(project, _store(project), _components(one))
    assert (manifest.run.counts.error, manifest.run.status) == (1, RunStatus.COMPLETED)
    assert manifest.run.metrics["task_success_rate"].n == 4


# ---------------------------------------------------------------- refusals and failures


def test_unsafe_profile_is_refused_before_the_run_exists(
    make_project: ProjectFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _project(make_project, cases=1, repeat=1, profile="none")
    store = _store(project)
    with pytest.raises(UnsafeProfileError, match="needs --unsafe-local"):
        execute_run(project, store, _components(FakeSandboxBackend(GOOD)))
    monkeypatch.setenv("CI", "true")
    with pytest.raises(UnsafeProfileError, match="refused in CI"):
        execute_run(
            project, store, _components(FakeSandboxBackend(GOOD)), RunOptions(unsafe_local=True)
        )
    assert store.list_runs() == []
    monkeypatch.delenv("CI")
    manifest = execute_run(
        project, store, _components(FakeSandboxBackend(GOOD)), RunOptions(unsafe_local=True)
    )
    assert manifest.run.status is RunStatus.COMPLETED


def test_unavailable_sandbox_is_refused_before_the_run_exists(make_project: ProjectFactory) -> None:
    project = _project(make_project, cases=1, repeat=1)
    store = _store(project)
    with pytest.raises(SandboxUnavailableError):
        execute_run(project, store, _components(FakeSandboxBackend(GOOD, unavailable=True)))
    assert store.list_runs() == []


def test_store_failure_stops_the_run_and_marks_it_failed(make_project: ProjectFactory) -> None:
    project = _project(make_project, cases=4, repeat=1)
    store = _store(project)
    calls = {"n": 0}
    original = store.write_trial

    def full_disk(run_id: str, record: TrialRecord) -> None:
        calls["n"] += 1
        if calls["n"] == 2:
            raise OSError(28, "No space left on device")
        original(run_id, record)

    store.write_trial = full_disk  # type: ignore[method-assign]
    backend = FakeSandboxBackend(GOOD)
    with pytest.raises(OSError, match="No space left"):
        execute_run(project, store, _components(backend), RunOptions(concurrency=1))
    (summary,) = store.list_runs()
    assert summary.status is RunStatus.FAILED
    assert backend.open_sessions == 0


# ---------------------------------------------------------------- speed


def _traced() -> bool:
    monitoring = sys.monitoring
    return sys.gettrace() is not None or monitoring.get_tool(monitoring.COVERAGE_ID) is not None


@pytest.mark.perf
@pytest.mark.skipif(_traced(), reason="timing is meaningless under coverage or a debugger")
def test_orchestrator_overhead_500_trials(make_project: ProjectFactory) -> None:
    project = _project(make_project, cases=100, repeat=5)
    start = time.perf_counter()
    manifest = execute_run(
        project, _store(project), _components(FakeSandboxBackend(GOOD)), RunOptions(concurrency=16)
    )
    elapsed = time.perf_counter() - start
    assert manifest.run.counts.total == 500
    assert elapsed < 5, f"500 trials took {elapsed:.2f} s"
