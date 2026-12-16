"""``gate check`` adds trials for an inconclusive rate, then reuses them."""

from __future__ import annotations

import json
import subprocess
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path

import gate_stability
import pytest
from project_files import MANIFEST, ProjectFactory
from typer.testing import CliRunner

from agenttrust_cli.main import app
from agenttrust_core.config import LoadOptions, load_project_or_raise
from agenttrust_core.gates.adaptive import load_rerun_note, store_rerun_note
from agenttrust_core.harness.pipeline import HarnessComponents
from agenttrust_core.harness.planning import CaseFilter, derive_seed
from agenttrust_core.harness.runner import RunOptions, execute_run
from agenttrust_core.llm import request_key
from agenttrust_core.llm.cassettes import CassetteHeader, CassetteRecorder, write_cassette
from agenttrust_core.llm.lock import update_lock
from agenttrust_core.models.domain import GateDecision
from agenttrust_core.models.enums import RunStatus, RunTrigger
from agenttrust_core.models.execution import AgentInvocation
from agenttrust_core.models.llm import ChatMessage, ModelRequest, ModelResponse
from agenttrust_core.store import open_local_store
from agenttrust_core.testing.fakes import (
    FakeEvaluator,
    FakeModelProvider,
    FakeSandboxBackend,
    NoPolicies,
    ScriptedAgent,
    ToolCall,
)

runner = CliRunner()
GOOD = ScriptedAgent(tool_calls=(ToolCall("lookup_order", {"order_id": "1"}),))


def _project(make_project: ProjectFactory) -> Path:
    case = (
        "    repeat: 3\n"
        "    input: {messages: [{role: user, content: hi}]}\n"
        "    expectations: [{type: tool_called, tool: lookup_order}]\n"
    )
    suite = "version: 1\nsuite: functional\ncases:\n" + "".join(
        f"  - id: {name}\n{case}" for name in ("a", "b", "c", "d")
    )
    gate = (
        "version: 1\ngate: release\n"
        "on_inconclusive:\n  action: rerun\n  max_extra_trials: 80\n"
        "conditions:\n  - id: success\n    metric: task_success_rate\n"
        '    op: ">="\n    value: 0.8\n'
    )
    manifest = (
        MANIFEST
        + "sandbox: {profile: standard}\n"
        + "suites:\n  - suites/functional.yaml\n"
        + "gates:\n  - gates/release.yaml\n"
    )
    return make_project(
        {
            "agenttrust.yaml": manifest,
            "suites/functional.yaml": suite,
            "gates/release.yaml": gate,
        }
    )


def _components(agent: object = GOOD) -> HarnessComponents:
    return HarnessComponents(
        sandbox=FakeSandboxBackend(agent),  # type: ignore[arg-type]
        evaluator=FakeEvaluator(),
        policies=NoPolicies(),
    )


def _base(root: Path) -> str:
    project = load_project_or_raise(root, LoadOptions(environ={}, dotenv=False))
    store = open_local_store(root, environ={})
    manifest = execute_run(project, store, _components(), RunOptions(seed=7, concurrency=1))
    return manifest.run.id


def _check(root: Path, *args: str):
    return runner.invoke(app, ["gate", "check", "release", "--project", str(root), *args])


def test_a_gate_that_opts_out_is_not_extended(make_project: ProjectFactory) -> None:
    root = _project(make_project)
    path = root / "gates/release.yaml"
    path.write_text(path.read_text().replace("action: rerun", "action: none"))
    project = load_project_or_raise(root, LoadOptions(environ={}, dotenv=False))
    from rich.console import Console

    from agenttrust_cli.commands.gate import _extend

    assert _extend(Console(), None, project, ("release",), "run_x", rerun=True) is None  # type: ignore[arg-type]


@pytest.fixture
def make_project(tmp_path: Path) -> ProjectFactory:
    def make(files: dict[str, str]) -> Path:
        for relative, content in files.items():
            path = tmp_path / "project" / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        return tmp_path / "project"

    return make


def test_gate_check_reruns_then_reuses_and_latest_stays_on_the_base(
    make_project: ProjectFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("AGENTTRUST_HOME", raising=False)
    monkeypatch.setattr(
        "agenttrust_cli.commands.gate.load_components", lambda _project: _components()
    )
    root = _project(make_project)
    run_id = _base(root)
    skipped = _check(root, "--run", run_id, "--no-rerun", "--no-color")
    assert skipped.exit_code == 1, skipped.output
    assert "INCONCLUSIVE" in skipped.stdout
    assert "may add up to" not in skipped.stdout

    junit = root / "gate.xml"
    summary = root / "gate.md"
    decided = _check(
        root,
        "--run",
        run_id,
        "--format",
        "json",
        "--junit",
        str(junit),
        "--summary",
        str(summary),
        "--no-color",
    )
    assert decided.exit_code == 0, decided.output
    assert "may add up to 80 trials" in decided.output
    payload = json.loads(decided.stdout)
    assert payload["result"] == "PASS"
    assert payload["extra_trials"] > 0
    assert payload["extension_run_id"]
    assert "mean of these cases" in payload["conditions"][0]["reason"]
    assert "<testcase" in junit.read_text(encoding="utf-8")
    assert "Extension:" in summary.read_text(encoding="utf-8")

    store = open_local_store(root, environ={})
    extensions = [item for item in store.list_runs(limit=10) if item.trigger is RunTrigger.RERUN]
    assert len(extensions) == 1
    again = _check(root, "--run", run_id, "--format", "json", "--no-color")
    assert again.exit_code == 0, again.output
    assert json.loads(again.stdout)["extension_run_id"] == payload["extension_run_id"]
    assert (
        len([item for item in store.list_runs(limit=10) if item.trigger is RunTrigger.RERUN]) == 1
    )

    latest = _check(root, "--run", "latest", "--format", "json", "--no-color")
    assert latest.exit_code == 0, latest.output
    assert json.loads(latest.stdout)["run_id"] == run_id


@pytest.mark.parametrize("missing_last_attempt", [False, True])
def test_four_case_gate_can_block_a_regression_after_two_replay_rounds(
    make_project: ProjectFactory, monkeypatch: pytest.MonkeyPatch, missing_last_attempt: bool
) -> None:
    monkeypatch.delenv("AGENTTRUST_HOME", raising=False)
    monkeypatch.delenv("AGENTTRUST_SIGNING_KEY", raising=False)
    root = _project(make_project)
    gate = root / "gates/release.yaml"
    gate.write_text(
        gate.read_text()
        .replace("max_extra_trials: 80", "max_extra_trials: 8")
        .replace("value: 0.8", "value: 0.9")
        .replace(
            "gate: release\n", "gate: release\nbaseline: tag:prod-current\nbaseline_mode: stored\n"
        )
        + "  - id: regression\n"
        "    metric: task_success_rate\n"
        "    suite: functional\n"
        "    compare: baseline\n"
        "    max_regression: 0.05\n"
    )
    _demo_attempts(root, missing_last_attempt=missing_last_attempt)
    project = load_project_or_raise(root, LoadOptions(environ={}, dotenv=False))
    store = open_local_store(root, environ={})
    options = RunOptions(seed=7, concurrency=1, model_mode="replay", replay=True)
    baseline = execute_run(project, store, _components(), options)
    store.set_tag("prod-current", baseline.run.id)

    passing = {
        derive_seed(7, "functional", case, attempt)
        for case in ("a", "b", "c")
        for attempt in (1, 2, 3)
    } | {derive_seed(7, "functional", case, 4) for case in ("c", "d")}

    def candidate_script(invocation: AgentInvocation) -> ScriptedAgent:
        return GOOD if invocation.seed in passing else ScriptedAgent()

    components = _components(candidate_script)
    candidate = execute_run(project, store, components, options)
    monkeypatch.setattr("agenttrust_cli.commands.gate.load_components", lambda _project: components)
    args = ("--run", candidate.run.id, "--format", "json", "--no-color")
    initial = _check(root, *args, "--no-rerun")
    assert initial.exit_code == 1, initial.output
    initial_decision = GateDecision.model_validate_json(initial.stdout)
    assert initial_decision.result == "INCONCLUSIVE"
    assert [item.outcome for item in initial_decision.conditions] == ["inconclusive", "warn"]

    completed = _check(root, *args)
    assert completed.exit_code == 1, completed.output
    decision = GateDecision.model_validate_json(completed.stdout)
    absolute, relative = decision.conditions
    if missing_last_attempt:
        assert decision.result == "INCONCLUSIVE"
        assert decision.extra_trials == 4
        assert absolute.outcome == "inconclusive"
        assert absolute.rerun_stop == "cassette_missing"
        assert relative.outcome == "warn"
    else:
        assert decision.result == "FAIL"
        assert decision.blocked
        assert decision.extra_trials == 8
        assert absolute.extra_rounds == 2
        assert absolute.outcome == "fail"
        assert absolute.rerun_stop == "decided"
        assert absolute.ci_high == pytest.approx(0.891694, abs=1e-5)
        assert relative.outcome == "fail"
        assert relative.observed == pytest.approx(0.45)
        assert relative.n == 20
        assert relative.ci_low is not None
        assert relative.ci_low > 0.05


@pytest.mark.parametrize("mode", ["replay", "live"])
def test_rerun_model_cost_reports_only_new_provider_spend(
    make_project: ProjectFactory, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    monkeypatch.delenv("AGENTTRUST_HOME", raising=False)
    monkeypatch.delenv("AGENTTRUST_SIGNING_KEY", raising=False)
    root = _project(make_project)
    manifest = root / "agenttrust.yaml"
    priced = manifest.read_text().replace(
        "  tools:", "    pricing: {input_usd_per_mtok: 100, output_usd_per_mtok: 100}\n  tools:", 1
    )
    if mode == "replay":
        priced += "defaults: {budget_usd: 0.0001}\n"
    manifest.write_text(priced)
    gate = root / "gates/release.yaml"
    gate.write_text(
        gate.read_text()
        .replace("max_extra_trials: 80", "max_extra_trials: 8")
        .replace("value: 0.8", "value: 0.9")
    )
    suite = root / "suites/functional.yaml"
    replayed = suite.read_text()
    talker = ScriptedAgent(tool_calls=GOOD.tool_calls, model_prompts=("Where is my order?",))
    provider = FakeModelProvider()
    # The real component loader serves no model; the run and gate commands add the gateway.
    for module in ("run", "gate"):
        monkeypatch.setattr(
            f"agenttrust_cli.commands.{module}.load_components",
            lambda _project: _components(talker),
        )
    monkeypatch.setattr(
        "agenttrust_cli.commands.run.default_providers", lambda secret: {"anthropic": provider}
    )
    monkeypatch.setattr(
        "agenttrust_cli.commands.run.provider_key", lambda loaded, mode, errors: "sk-test"
    )

    common = ("--project", str(root), "--seed", "7", "--unsafe-local", "--no-color")
    if mode == "replay":
        suite.write_text(replayed.replace("repeat: 3", "repeat: 5"))
        recorded = runner.invoke(app, ["run", "--record", "--budget-usd", "1", *common])
        assert recorded.exit_code == 0, recorded.output
        assert len(provider.requests) == 20
        suite.write_text(replayed)
    flags = ["--model-mode", "replay"] if mode == "replay" else []
    base = runner.invoke(app, ["run", *flags, *common])
    assert base.exit_code == 0, base.output
    calls = len(provider.requests)
    store = open_local_store(root, environ={})
    run_id = store.list_runs(limit=1)[0].run_id
    assert store.get_run(run_id).run.cost.usd == Decimal("0.0180")

    summary = root / "model-gate.md"
    checked = _check(
        root, "--run", run_id, "--format", "json", "--summary", str(summary), "--no-color"
    )
    assert checked.exit_code == 1, checked.output
    decision = GateDecision.model_validate_json(checked.stdout)
    condition = decision.conditions[0]
    assert condition.extra_trials == 8
    assert condition.rerun_stop == "max_extra_trials"
    extension = decision.extension_run_id
    assert extension is not None
    statuses = {record.trial.status.value for record in store.iter_trials(extension)}
    assert statuses == {"passed"}
    assert store.get_run(extension).run.cost.usd == Decimal("0.012")
    expected = Decimal(0) if mode == "replay" else Decimal("0.012")
    assert decision.extra_cost_usd == expected
    assert Decimal(json.loads(checked.stdout)["extra_cost_usd"]) == expected
    assert f"8 trials, {decision.extra_cost_usd} USD" in summary.read_text()
    if mode == "replay":
        assert len(provider.requests) == calls
        assert "8 replay trials" in checked.stderr
        assert "USD" not in checked.stderr
        # A note written before upgrading can still hold the recorded cost.
        note = load_rerun_note(store, extension)
        assert note is not None
        assert note.extra_cost_usd == 0
        legacy = note.model_copy(update={"extra_cost_usd": Decimal("0.012")})
        store_rerun_note(store, legacy)
    else:
        assert len(provider.requests) == calls + 8
        assert "about 0.02 USD" in checked.stderr
    reused = _check(root, "--run", run_id, "--no-rerun", "--no-color")
    assert reused.exit_code == 1, reused.output
    assert f"trials 8 cost {decision.extra_cost_usd}" in reused.stdout


def test_a_recorded_run_is_not_extended(
    make_project: ProjectFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("AGENTTRUST_HOME", raising=False)
    root = _project(make_project)
    monkeypatch.setattr(
        "agenttrust_cli.commands.gate.load_components", lambda _project: _components()
    )
    project = load_project_or_raise(root, LoadOptions(environ={}, dotenv=False))
    store = open_local_store(root, environ={})
    options = RunOptions(seed=7, concurrency=1, model_mode="record")
    run_id = execute_run(project, store, _components(), options).run.id
    result = _check(root, "--run", run_id, "--no-color")
    assert result.exit_code == 2, result.output
    assert "recorded its model calls" in result.output


def _demo_attempts(root: Path, *, missing_last_attempt: bool) -> None:
    """Create synthetic replay metadata so the extension checks real attempt coverage."""
    header = CassetteHeader(
        provider="anthropic", model="small-model", seed=7, recorded_at=datetime.now(UTC)
    )
    request = ModelRequest(messages=(ChatMessage(role="user", content="hi"),))
    response = ModelResponse(
        message=ChatMessage(role="assistant", content="ok"), finish_reason="stop", source="live"
    )
    key = request_key(header.provider, header.model, request)
    cassettes = root / "cassettes"
    paths = []
    for name in ("a", "b", "c", "d"):
        recorder = CassetteRecorder(header)
        end = 5 if missing_last_attempt and name == "d" else 6
        for attempt in range(1, end):
            recorder.record(attempt, key, request, response)
        path = cassettes / "functional" / f"{name}.jsonl"
        write_cassette(path, header, recorder.entries)
        paths.append(path)
    update_lock(cassettes, paths)


def test_ctrl_c_during_a_rerun_stores_no_decision(
    make_project: ProjectFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("AGENTTRUST_HOME", raising=False)

    def stop(_invocation: object) -> ScriptedAgent:
        raise KeyboardInterrupt

    monkeypatch.setattr(
        "agenttrust_cli.commands.gate.load_components", lambda _project: _components(stop)
    )
    root = _project(make_project)
    run_id = _base(root)
    interrupted = _check(root, "--run", run_id, "--no-color")
    assert interrupted.exit_code == 130, interrupted.output
    store = open_local_store(root, environ={})
    extensions = [item for item in store.list_runs(limit=10) if item.trigger is RunTrigger.RERUN]
    assert len(extensions) == 1
    assert store.get_run(extensions[0].run_id).run.status is RunStatus.CANCELLED
    assert list((root / ".agenttrust" / "gate-decisions").glob("*.json")) == []


def test_a_runner_that_cannot_load_exits_2(
    make_project: ProjectFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agenttrust_cli.components import COMPONENTS, ComponentUnavailableError
    from agenttrust_core.errors import PluginError

    monkeypatch.delenv("AGENTTRUST_HOME", raising=False)
    root = _project(make_project)
    run_id = _base(root)

    def unavailable(_project: object) -> HarnessComponents:
        raise ComponentUnavailableError(COMPONENTS[0])

    monkeypatch.setattr("agenttrust_cli.commands.gate.load_components", unavailable)
    missing = _check(root, "--run", run_id, "--no-color")
    assert missing.exit_code == 2, missing.output
    assert "not available" in missing.output

    def plugin(_project: object) -> HarnessComponents:
        raise PluginError("missing entry point")

    monkeypatch.setattr("agenttrust_cli.commands.gate.load_components", plugin)
    failed = _check(root, "--run", run_id, "--no-color")
    assert failed.exit_code == 2, failed.output
    assert "missing entry point" in failed.output


def test_gate_check_repeats_an_extension_on_independent_store_copies(
    make_project: ProjectFactory, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _project(make_project)
    monkeypatch.setattr(gate_stability, "_QUICKSTART", root)
    monkeypatch.setattr(gate_stability, "_CASES", ("a", "b", "c"))
    monkeypatch.setattr(gate_stability, "_REPETITIONS", 2)
    monkeypatch.setenv("AGENTTRUST_SIGNING_KEY", "a-test-key-that-must-not-reach-the-checks")
    monkeypatch.setattr("agenttrust_core.harness.pipeline.time.sleep", lambda _seconds: None)
    monkeypatch.setattr(
        "agenttrust_cli.commands.gate.load_components", lambda _project: _components()
    )
    base_ids = set()
    extension_ids = set()
    original_run = subprocess.run

    def invoke(args: list[str], **kwargs):
        if args[1:3] != ["-m", "agenttrust_cli"]:
            return original_run(args, **kwargs)
        env = kwargs["env"]
        assert "AGENTTRUST_SIGNING_KEY" not in env
        command = args[3:]
        project = Path(command[command.index("--project") + 1])
        store_env = {"AGENTTRUST_HOME": env["AGENTTRUST_HOME"]}
        if command[0] == "run":
            config = load_project_or_raise(project, LoadOptions(environ={}, dotenv=False))
            store = open_local_store(project, environ=store_env)
            base = execute_run(
                config,
                store,
                _components(),
                RunOptions(
                    seed=7, concurrency=1, filter=CaseFilter(cases=frozenset({"a", "b", "c"}))
                ),
            )
            base_ids.add(base.run.id)
            return subprocess.CompletedProcess(args, 0, stdout=b"")
        store = open_local_store(project, environ=store_env)
        assert [run.run_id for run in store.list_runs()] == list(base_ids)
        # The in-process check sees the same environment as the subprocess would.
        result = runner.invoke(app, command, env={**store_env, "AGENTTRUST_SIGNING_KEY": None})
        assert GateDecision.model_validate_json(result.stdout).signature is None
        assert result.exit_code in (0, 1), result.output
        decision = GateDecision.model_validate_json(result.stdout)
        extension_id = decision.extension_run_id
        assert extension_id is not None
        assert extension_id not in extension_ids
        extension_ids.add(extension_id)
        return subprocess.CompletedProcess(args, result.exit_code, stdout=result.stdout.encode())

    monkeypatch.setattr(gate_stability.subprocess, "run", invoke)
    report = tmp_path / "gate-stability.txt"
    assert gate_stability.main(["--report", str(report)]) == 0
    assert "2/2 identical (100.0%)" in report.read_text()
    assert "Extra trials per check: 3, 3" in report.read_text()
    assert len(base_ids) == 1
    assert len(extension_ids) == 2
