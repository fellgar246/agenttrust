"""Isolated recording profiles and publication for the LangGraph model comparison."""

import runpy
import sys
from pathlib import Path

import pytest
from langgraph_model_release import prepare
from ruamel.yaml import YAML

from agenttrust_core.config import LoadOptions, load_project_or_raise

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "examples/langgraph-support"


def test_both_models_use_the_same_four_objective_cases(tmp_path: Path) -> None:
    model = tmp_path / "candidate.yaml"
    model.write_text("provider: openai\nname: gpt-5.4-nano-2026-03-17\n", encoding="utf-8")
    roots = (tmp_path / "baseline", tmp_path / "candidate")
    prepare(SOURCE, roots[0], "baseline")
    prepare(SOURCE, roots[1], "candidate", model=model, attempts=5)
    baseline, candidate = [
        load_project_or_raise(root, LoadOptions(environ={}, dotenv=False)) for root in roots
    ]
    assert baseline.manifest.agent.entrypoint == candidate.manifest.agent.entrypoint
    assert baseline.manifest.agent.model.name == "gpt-5-mini-2025-08-07"
    assert candidate.manifest.agent.model.name == "gpt-5.4-nano-2026-03-17"
    assert baseline.manifest.defaults.repeat == 3
    assert candidate.manifest.defaults.repeat == 5
    assert baseline.manifest.defaults.cassettes == "cassettes/v1"
    assert candidate.manifest.defaults.cassettes == "cassettes/v3"
    suite = YAML(typ="safe").load((roots[0] / "suites/functional.yaml").read_text())
    original = YAML(typ="safe").load((SOURCE / "suites/functional.yaml").read_text())
    assert len(suite["cases"]) == 4
    for actual, historical in zip(suite["cases"], original["cases"], strict=True):
        assert repr(actual["tools"]["mocks"]) == repr(historical["tools"]["mocks"])
    assert all(
        expectation["type"] != "llm_judge"
        for case in suite["cases"]
        for expectation in case["expectations"]
    )
    assert (roots[0] / "suites/functional.yaml").read_bytes() == (
        roots[1] / "suites/functional.yaml"
    ).read_bytes()
    assert all(not (root / ".env").exists() for root in roots)


def test_judge_uses_its_own_models_and_recordings(tmp_path: Path) -> None:
    destination = tmp_path / "judge"
    prepare(SOURCE, destination, "judge")
    project = load_project_or_raise(destination, LoadOptions(environ={}, dotenv=False))
    manifest = project.manifest
    assert manifest.agent.model.name == "gpt-5.4-mini-2026-03-17"
    assert manifest.judges["default"].name == "gpt-5.4-mini-2026-03-17"
    assert manifest.judges["default"].params.max_tokens == 1024
    assert str(manifest.defaults.cassettes) == "cassettes/judge-refresh"
    assert (destination / "suites/functional.yaml").read_bytes() == (
        SOURCE / "suites/functional.yaml"
    ).read_bytes()
    with pytest.raises(ValueError, match="outside the source"):
        prepare(SOURCE, SOURCE / "nested", "baseline")


def test_prepare_command_validates_the_candidate_descriptor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = ROOT / "scripts/langgraph_model_release.py"
    destination = tmp_path / "candidate"
    monkeypatch.setattr(sys, "argv", [str(script), "candidate", str(destination)])
    with pytest.raises(SystemExit) as error:
        runpy.run_path(str(script), run_name="__main__")
    assert error.value.code == 2

    model = tmp_path / "candidate.yaml"
    model.write_text("[]\n", encoding="utf-8")
    with pytest.raises(ValueError, match="expected a YAML mapping"):
        prepare(SOURCE, destination, "candidate", model=model)
    assert not destination.exists()

    model.write_text("provider: openai\nname: gpt-5.4-nano-2026-03-17\n", encoding="utf-8")
    sys.argv.extend(("--model", str(model)))
    runpy.run_path(str(script), run_name="__main__")
    assert (destination / "agenttrust.yaml").is_file()


def test_model_comment_has_a_separately_scanned_artifact() -> None:
    workflow = YAML(typ="safe").load((ROOT / ".github/workflows/ci.yml").read_text())
    jobs = workflow["jobs"]
    steps = jobs["langgraph-example"]["steps"]
    scan_index, scan = next(
        (index, step)
        for index, step in enumerate(steps)
        if step.get("id") == "scan-langgraph-model-summary"
    )
    upload_index, upload = next(
        (index, step)
        for index, step in enumerate(steps)
        if step.get("with", {}).get("name") == "langgraph-model-summary"
    )
    assert scan_index < upload_index
    assert upload_index < next(
        index
        for index, step in enumerate(steps)
        if step.get("name") == "Replay the refreshed refund judge"
    )
    assert "agenttrust scan langgraph-model-summary.md" in scan["run"]
    assert "steps.scan-langgraph-model-summary.outcome == 'success'" in upload["if"]
    comment = jobs["gate-comment"]
    assert "langgraph-example" in comment["needs"]
    assert any(
        step.get("with", {}).get("name") == "langgraph-model-summary" for step in comment["steps"]
    )
    assert "<!-- agenttrust-langgraph-model-gate -->" in comment["steps"][-1]["with"]["script"]
