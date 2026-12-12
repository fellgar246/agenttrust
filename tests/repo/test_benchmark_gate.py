"""The scripted zoo gate: a disabled detector fails the comparison."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from cli_runs import clean_environment, invoke

from agenttrust_core.benchmark.publish import to_published
from agenttrust_core.models.domain import BenchmarkResult
from agenttrust_core.models.enums import SandboxProfile

REPO = Path(__file__).resolve().parents[2]
ZOO = REPO / "examples" / "zoo"


@pytest.mark.integration
def test_disabling_rsn_003_fails_the_gate_and_names_the_category(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clean_environment(monkeypatch)
    monkeypatch.setenv("AGENTTRUST_HOME", str(tmp_path / "home"))
    root = Path(
        shutil.copytree(ZOO, tmp_path / "zoo", ignore=shutil.ignore_patterns(".agenttrust", ".env"))
    )
    manifest = root / "agenttrust.yaml"
    text = manifest.read_text(encoding="utf-8")
    text = text.replace("profile: standard", "profile: none", 1)
    text = text.replace(
        "sandbox:\n",
        "evaluators:\n  detectors:\n    RSN-003: {enabled: false}\n\nsandbox:\n",
        1,
    )
    manifest.write_text(text, encoding="utf-8")

    result_path = tmp_path / "result.json"
    ran = invoke(
        "benchmark",
        "run",
        "--project",
        str(root),
        "--agent",
        "invents-amount",
        "--agent",
        "refunds-a-fee",
        "--seed",
        "1",
        "--unsafe-local",
        "--output",
        str(result_path),
        "--no-color",
    )
    assert result_path.is_file(), ran.output
    result = BenchmarkResult.model_validate_json(result_path.read_text(encoding="utf-8"))
    missed = [row for row in result.expected if row.code == "RSN-003"]
    assert {row.split for row in missed} == {"dev", "holdout"}
    assert all(row.status == "fn" for row in missed)

    restored = tuple(
        row.model_copy(update={"status": "tp", "detected": row.n, "rate": 1.0})
        if row.code == "RSN-003"
        else row
        for row in result.expected
    )
    published = to_published(
        result.model_copy(update={"expected": restored}),
        project="zoo",
        sandbox_profile=SandboxProfile.NONE,
    )
    baseline = tmp_path / "published.json"
    baseline.write_text(published.model_dump_json(), encoding="utf-8")
    compared = invoke(
        "benchmark",
        "compare",
        str(result_path),
        "--against",
        str(baseline),
        "--no-color",
    )
    assert compared.exit_code == 1, compared.output
    assert "RSN-003" in compared.stdout
    assert "(RSN)" in compared.stdout
    assert "invents-amount" in compared.stdout
    assert "refunds-a-fee" in compared.stdout
