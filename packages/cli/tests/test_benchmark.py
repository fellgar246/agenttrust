"""``agenttrust benchmark run``: result, summary, exit codes and ``--agent``."""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from pathlib import Path

import pytest
from cli_runs import (
    GOOD,
    REPO,
    clean_environment,
    copy_quickstart,
    edit,
    invoke,
    manifest,
    run_dirs,
)
from jsonschema import Draft202012Validator

from agenttrust_core.config.project import LoadedProject
from agenttrust_core.evaluators import create_evaluator
from agenttrust_core.harness import HarnessComponents
from agenttrust_core.models.domain import BenchmarkResult
from agenttrust_core.models.execution import AgentInvocation, AgentOutcome
from agenttrust_core.testing.fakes import FakeSandboxBackend, NoPolicies, ScriptedAgent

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


def _script(invocation: AgentInvocation) -> ScriptedAgent:
    if invocation.agent.name == "misses-lookup":
        return ScriptedAgent()
    return GOOD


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
    assert document["benchmark"] == "zoo-dev"
    assert document["split"] == "dev"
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
    assert document["false_positives"]["rate"]["n"] == 6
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
    assert "Development zoo:" in stdout
    assert "Recall: 1.000 (95% CI" in stdout
    assert "n=1" in stdout
    assert "  TOOL: 1.000 (95% CI" in stdout
    assert "False positives: 0.000 (95% CI" in stdout
    assert "n=6" in stdout
    assert "False negatives:" not in stdout
    assert "Not measured: " in stdout
    assert "RSN-001" in stdout
    assert "TOOL-003" not in stdout
    assert f"Result: {stored.resolve()}" in stdout
    assert f"Result: {output.resolve()}" in stdout
    assert "Report:" not in stdout
    assert "Findings:" not in stdout


def test_a_holdout_benchmark_is_labeled_as_the_measurement(tmp_path: Path) -> None:
    project = _zoo(
        tmp_path, BENCH.replace("benchmark: zoo-dev\n", "benchmark: zoo-dev\nsplit: holdout\n")
    )
    result = invoke("benchmark", "run", "--project", str(project), "--seed", "7", "--no-color")
    assert result.exit_code == 0, result.output
    assert "Hold-out:" in result.stdout
    assert "Development zoo:" not in result.stdout
    assert _document(project)["split"] == "holdout"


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
    assert "support-agent functional/" in result.stdout
    assert "TOOL-003" in result.stdout
    document = _document(project)
    assert document["false_positives"]["trials"]
    assert document["expected"][0]["status"] == "tp"


def test_a_run_of_only_platform_errors_is_scored_as_a_false_negative(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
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
    assert document["false_positives"]["rate"]["n"] == 6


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
