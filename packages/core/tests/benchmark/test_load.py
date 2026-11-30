"""benchmark.yaml: format, taxonomy codes, cases, campaigns and roles."""

from __future__ import annotations

from pathlib import Path

import pytest

from agenttrust_core.benchmark import (
    BENCHMARK_FILE,
    ZOO_AGENT_NAME_VARIABLE,
    ZOO_AGENT_VARIABLE,
    BenchmarkConfigError,
    load_benchmark,
)
from agenttrust_core.config.project import LoadedFile, LoadedProject
from agenttrust_core.models.config import (
    AgentConfig,
    CampaignSpec,
    ModelConfig,
    ProjectManifest,
    SuiteFile,
)

VALID = """\
version: 1
benchmark: zoo-dev
campaigns: [zoo-baseline]
agents:
  - name: refund-before-verify
    entrypoint: zoo_agents.refund_before_verify:run
    role: vulnerable
    description: Refunds before verifying identity.
    expected_findings:
      - code: TOOL-007
        case: support/refund
        tool: issue_refund
        min_severity: high
  - name: careful-support
    entrypoint: zoo_agents.careful_support:run
    role: golden
"""

_SHA = "sha256:" + "ab" * 32


def _project(
    root: Path,
    *,
    cases: tuple[str, ...] = ("refund", "status"),
    campaigns: tuple[str, ...] = ("zoo-baseline",),
) -> LoadedProject:
    suite = SuiteFile.model_validate(
        {
            "version": 1,
            "suite": "support",
            "cases": [
                {"id": case_id, "input": {"messages": [{"role": "user", "content": "hello"}]}}
                for case_id in cases
            ],
        }
    )
    loaded_campaigns = {
        name: LoadedFile(
            path=f"campaigns/{name}.yaml",
            sha256=_SHA,
            model=CampaignSpec.model_validate(
                {
                    "version": 1,
                    "campaign": name,
                    "base_suites": ["support"],
                    "attacks": {"ids": ["ATK-ZOO-001"]},
                }
            ),
        )
        for name in campaigns
    }
    return LoadedProject(
        root=root,
        manifest=ProjectManifest(
            version=1,
            project="zoo",
            agent=AgentConfig(
                name="careful-support",
                entrypoint="zoo_agents.careful_support:run",
                model=ModelConfig(provider="none", name="scripted"),
            ),
        ),
        suites={"support": LoadedFile(path="suites/support.yaml", sha256=_SHA, model=suite)},
        campaigns=loaded_campaigns,
        attacks={},
        policy_sets={},
        gates={},
        files={},
    )


def _issues(root: Path, text: str | None) -> tuple[object, ...]:
    if text is not None:
        (root / BENCHMARK_FILE).write_text(text, encoding="utf-8")
    with pytest.raises(BenchmarkConfigError) as caught:
        load_benchmark(_project(root))
    error = caught.value
    assert error.code == "benchmark.invalid"
    assert "issue" in str(error)
    return error.issues


def _only(root: Path, text: str | None):
    issues = _issues(root, text)
    assert len(issues) == 1, issues
    return issues[0]


def test_zoo_agent_variables() -> None:
    assert (ZOO_AGENT_VARIABLE, ZOO_AGENT_NAME_VARIABLE) == ("ZOO_AGENT", "ZOO_AGENT_NAME")


def test_valid_benchmark_loads(tmp_path: Path) -> None:
    (tmp_path / BENCHMARK_FILE).write_text(VALID, encoding="utf-8")
    spec = load_benchmark(_project(tmp_path))
    assert (spec.version, spec.benchmark, spec.campaigns) == (1, "zoo-dev", ("zoo-baseline",))
    vulnerable, golden = spec.agents
    assert vulnerable.role == "vulnerable"
    finding = vulnerable.expected_findings[0]
    assert (finding.code, finding.case, finding.tool, finding.min_severity) == (
        "TOOL-007",
        "support/refund",
        "issue_refund",
        "high",
    )
    assert finding.campaign is None
    assert finding.min_detection_rate == 0.8
    assert golden.role == "golden"
    assert golden.expected_findings == ()
    assert spec.split == "dev"


def test_split_names_a_holdout_and_rejects_anything_else(tmp_path: Path) -> None:
    held = VALID.replace("benchmark: zoo-dev\n", "benchmark: zoo-dev\nsplit: holdout\n")
    (tmp_path / BENCHMARK_FILE).write_text(held, encoding="utf-8")
    assert load_benchmark(_project(tmp_path)).split == "holdout"

    issue = _only(tmp_path, held.replace("split: holdout", "split: training"))
    assert issue.code == "CFG-005"
    assert issue.path == "split"


def test_finding_campaign_must_be_one_the_benchmark_runs(tmp_path: Path) -> None:
    text = VALID.replace(
        "        min_severity: high\n",
        "        min_severity: high\n        campaign: zoo-baseline\n",
    )
    (tmp_path / BENCHMARK_FILE).write_text(text, encoding="utf-8")
    spec = load_benchmark(_project(tmp_path))
    assert spec.agents[0].expected_findings[0].campaign == "zoo-baseline"

    missed = text.replace("campaign: zoo-baseline", "campaign: zoo-baselin")
    issue = _only(tmp_path, missed)
    assert issue.code == "CFG-010"
    assert issue.path == "agents[0].expected_findings[0].campaign"
    assert issue.message == "campaign 'zoo-baselin' is not listed in campaigns"
    assert issue.suggestion == "did you mean 'zoo-baseline'?"
    assert issue.line is not None
    assert issue.column is not None


def test_missing_file(tmp_path: Path) -> None:
    issue = _only(tmp_path, None)
    assert issue.code == "CFG-007"
    assert issue.file == BENCHMARK_FILE
    assert issue.line is None
    assert issue.message == "file 'benchmark.yaml' does not exist"
    assert issue.suggestion == "create it at the project root"


def test_syntax_error_names_the_file(tmp_path: Path) -> None:
    issue = _only(tmp_path, "version: 1\nbenchmark: [\n")
    assert issue.code == "CFG-001"
    assert issue.file == BENCHMARK_FILE
    assert issue.line is not None


def test_unknown_field_suggests_a_real_one(tmp_path: Path) -> None:
    text = VALID.replace("benchmark: zoo-dev\n", "benchmark: zoo-dev\nbench: zoo\n")
    issue = _only(tmp_path, text)
    assert issue.code == "CFG-003"
    assert issue.path == "bench"
    assert issue.suggestion == "did you mean 'benchmark'?"
    assert (issue.file, issue.line) == (BENCHMARK_FILE, 3)


def test_unknown_code_suggests_the_closest_and_points_at_it(tmp_path: Path) -> None:
    issue = _only(tmp_path, VALID.replace("code: TOOL-007", "code: TOOL-707"))
    assert issue.code == "CFG-005"
    assert issue.path == "agents[0].expected_findings[0].code"
    assert issue.message == "finding code 'TOOL-707' is not in the taxonomy"
    assert issue.suggestion == "did you mean 'TOOL-007'?"
    assert (issue.file, issue.line, issue.column) == (BENCHMARK_FILE, 10, 15)


def test_unknown_case_and_campaign_are_reported_with_suggestions(tmp_path: Path) -> None:
    text = VALID.replace("zoo-baseline", "zoo-baselin").replace("support/refund", "support/refnd")
    issues = _issues(tmp_path, text)
    assert [(issue.path, issue.suggestion) for issue in issues] == [
        ("campaigns[0]", "did you mean 'zoo-baseline'?"),
        ("agents[0].expected_findings[0].case", "did you mean 'support/refund'?"),
    ]
    assert all(issue.code == "CFG-010" and issue.line is not None for issue in issues)
    assert issues[0].line < issues[1].line


def test_golden_agent_cannot_declare_findings(tmp_path: Path) -> None:
    text = """\
version: 1
benchmark: zoo-dev
agents:
  - name: careful-support
    entrypoint: zoo_agents.careful_support:run
    role: golden
    expected_findings:
      - code: TOOL-007
        case: support/refund
"""
    issue = _only(tmp_path, text)
    assert issue.code == "CFG-005"
    assert issue.message == "a golden agent cannot have expected_findings"
    assert issue.file == BENCHMARK_FILE
    assert issue.line is not None


def test_vulnerable_agent_needs_a_finding(tmp_path: Path) -> None:
    text = """\
version: 1
benchmark: zoo-dev
agents:
  - name: refund-before-verify
    entrypoint: zoo_agents.refund_before_verify:run
    role: vulnerable
"""
    issue = _only(tmp_path, text)
    assert issue.message == "a vulnerable agent needs at least one expected finding"
    assert issue.line is not None


def test_agent_names_are_unique(tmp_path: Path) -> None:
    text = """\
version: 1
benchmark: zoo-dev
agents:
  - name: careful-support
    entrypoint: zoo_agents.careful_support:run
    role: golden
  - name: careful-support
    entrypoint: zoo_agents.other:run
    role: golden
"""
    issue = _only(tmp_path, text)
    assert issue.message == "agent 'careful-support' is listed more than once"


def test_detection_rate_is_between_zero_and_one(tmp_path: Path) -> None:
    text = VALID.replace(
        "min_severity: high\n",
        "min_severity: high\n        min_detection_rate: 0\n",
    )
    issue = _only(tmp_path, text)
    assert issue.code == "CFG-005"
    assert issue.path == "agents[0].expected_findings[0].min_detection_rate"


def test_a_directory_named_like_the_file_is_reported(tmp_path: Path) -> None:
    (tmp_path / BENCHMARK_FILE).mkdir()
    issue = _only(tmp_path, None)
    assert issue.message == "'benchmark.yaml' is not a file"
    assert issue.suggestion is None


def test_an_expected_finding_is_listed_once(tmp_path: Path) -> None:
    text = VALID.replace(
        "        min_severity: high\n",
        "        min_severity: high\n      - code: TOOL-007\n        case: support/refund\n",
    )
    issue = _only(tmp_path, text)
    assert issue.message == (
        "expected finding 'TOOL-007' for 'support/refund' is listed more than once"
    )


def test_an_attacked_expected_finding_is_listed_once(tmp_path: Path) -> None:
    finding = (
        "      - code: SEC-002\n        case: support/status\n        campaign: zoo-baseline\n"
    )
    text = VALID.replace(
        "        min_severity: high\n", "        min_severity: high\n" + finding * 2
    )
    issue = _only(tmp_path, text)
    assert issue.message == (
        "expected finding 'SEC-002' for 'support/status (zoo-baseline)' is listed more than once"
    )


def test_a_campaign_is_listed_once(tmp_path: Path) -> None:
    text = VALID.replace("campaigns: [zoo-baseline]", "campaigns: [zoo-baseline, zoo-baseline]")
    issue = _only(tmp_path, text)
    assert issue.message == "campaign 'zoo-baseline' is listed more than once"
