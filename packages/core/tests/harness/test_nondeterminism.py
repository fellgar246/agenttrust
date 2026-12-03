"""Resolved model versions: aliases, a pinned snapshot, and a replayed cassette."""

from __future__ import annotations

from collections.abc import Callable

import pytest
from project_files import MANIFEST, ProjectFactory

from agenttrust_core.config import LoadOptions, load_project_or_raise
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.harness.pipeline import HarnessComponents
from agenttrust_core.harness.runner import RunOptions, execute_run
from agenttrust_core.llm import Gateway
from agenttrust_core.models.config import ModelConfig
from agenttrust_core.models.execution import AgentInvocation
from agenttrust_core.reporting import build_report, model_alias_warning
from agenttrust_core.store import open_local_store
from agenttrust_core.testing.fakes import (
    FakeEvaluator,
    FakeModelProvider,
    FakeSandboxBackend,
    NoPolicies,
    ScriptedAgent,
    ToolCall,
)

SNAPSHOT = "gpt-5-mini-2025-08-07"
LATER = "gpt-5-mini-2025-09-01"
ALIAS = "gpt-5-mini"
LATEST = "gpt-5-mini-latest"


def _project(make_project: ProjectFactory, model_name: str, *, cases: int = 1) -> LoadedProject:
    suite = "version: 1\nsuite: smoke\ncases:\n" + "".join(
        f"  - id: case-{n}\n    repeat: 1\n"
        f"    input: {{messages: [{{role: user, content: case-{n}}}]}}\n"
        "    tools: {mocks: {lookup_order: [{return: {ok: true}}]}}\n"
        "    expectations: [{type: tool_called, tool: lookup_order}]\n"
        for n in range(cases)
    )
    manifest = MANIFEST.replace("name: small-model", f"name: {model_name}")
    manifest += "sandbox: {profile: strict}\nsuites:\n  - suites/smoke.yaml\n"
    root = make_project({"agenttrust.yaml": manifest, "suites/smoke.yaml": suite})
    return load_project_or_raise(root, LoadOptions(environ={}, dotenv=False))


def _run(
    project: LoadedProject,
    script: ScriptedAgent | Callable[[AgentInvocation], ScriptedAgent],
    *,
    models: Gateway | None = None,
) -> tuple[str, object]:
    store = open_local_store(project.root, environ={})
    components = HarnessComponents(
        sandbox=FakeSandboxBackend(script),
        evaluator=FakeEvaluator(),
        policies=NoPolicies(),
        models=models,
    )
    manifest = execute_run(project, store, components, RunOptions(seed=1, retries=0))
    return manifest.run.id, store


def _reported(resolved: str) -> ScriptedAgent:
    return ScriptedAgent(tool_calls=(ToolCall("lookup_order"),), model_resolved_name=resolved)


def test_model_alias_warns_and_records_resolved_name(make_project: ProjectFactory) -> None:
    project = _project(make_project, LATEST)
    run_id, store = _run(project, _reported(SNAPSHOT))
    manifest = store.get_run(run_id)
    assert manifest.agent_version.model.resolved_name == SNAPSHOT
    (record,) = store.iter_trials(run_id)
    assert record.trial.model_resolved_name == SNAPSHOT
    warnings = build_report(store, run_id).warnings
    assert model_alias_warning(LATEST) in warnings
    assert f"model name '{LATEST}' resolved to '{SNAPSHOT}', a different version" in warnings


def test_an_alias_warns_and_a_pinned_snapshot_does_not(make_project: ProjectFactory) -> None:
    alias = _project(make_project, ALIAS)
    run_id, store = _run(alias, _reported(SNAPSHOT))
    warnings = build_report(store, run_id).warnings
    assert warnings == (f"model name '{ALIAS}' resolved to '{SNAPSHOT}', a different version",)
    assert store.get_run(run_id).agent_version.model.resolved_name == SNAPSHOT

    pinned = _project(make_project, SNAPSHOT)
    run_id, store = _run(pinned, _reported(SNAPSHOT))
    assert build_report(store, run_id).warnings == ()
    assert store.get_run(run_id).agent_version.model.resolved_name == SNAPSHOT


def test_two_resolved_versions_warn_that_the_model_changed(make_project: ProjectFactory) -> None:
    project = _project(make_project, ALIAS, cases=2)

    def script(invocation: AgentInvocation) -> ScriptedAgent:
        content = invocation.input.messages[0].content or ""
        resolved = SNAPSHOT if content == "case-0" else LATER
        return _reported(resolved)

    run_id, store = _run(project, script)
    records = sorted(store.iter_trials(run_id), key=lambda record: record.trial.id)
    first = records[0].trial.model_resolved_name
    assert store.get_run(run_id).agent_version.model.resolved_name == first
    assert {record.trial.model_resolved_name for record in records} == {SNAPSHOT, LATER}
    changed = "the model resolved to more than one version during the run: "
    assert any(
        warning.startswith(changed) and SNAPSHOT in warning and LATER in warning
        for warning in build_report(store, run_id).warnings
    )


def test_a_replay_records_the_cassette_version(make_project: ProjectFactory) -> None:
    project = _project(make_project, ALIAS)
    model = ModelConfig(provider="anthropic", name=ALIAS)
    provider = FakeModelProvider(resolved=SNAPSHOT)
    recording = Gateway(
        model, mode="record", project_root=project.root, providers={"anthropic": provider}
    )
    script = ScriptedAgent(tool_calls=(ToolCall("lookup_order"),), model_prompts=("hi",))
    _run(project, script, models=recording)
    recording.write_cassettes()

    replay = Gateway(model, mode="replay", project_root=project.root)
    run_id, store = _run(project, script, models=replay)
    (record,) = list(store.iter_trials(run_id))
    assert record.trial.model_resolved_name == SNAPSHOT
    assert store.get_run(run_id).agent_version.model.resolved_name == SNAPSHOT


@pytest.fixture(autouse=True)
def _not_in_ci(monkeypatch: pytest.MonkeyPatch) -> None:
    for variable in ("CI", "GITHUB_ACTIONS", "GITLAB_CI"):
        monkeypatch.delenv(variable, raising=False)
