"""``agenttrust compare`` prints the experiment and keeps trial contents out of it."""

from __future__ import annotations

import io
import json
import os
import shutil
import stat
from datetime import UTC, datetime
from pathlib import Path

import pytest
from experiment_runs import TrialSpec, make_run, persist
from rich.console import Console
from typer.testing import CliRunner

from agenttrust_cli.commands import compare as compare_command
from agenttrust_cli.components import Component
from agenttrust_cli.main import app
from agenttrust_cli.messages import text
from agenttrust_core.errors import PluginLoadError
from agenttrust_core.experiments import ONLY_ATTACKS_NOTE, compare_runs
from agenttrust_core.harness.metrics import metric_key
from agenttrust_core.models.domain import (
    CostQualityFrontier,
    MetricDiff,
    MetricValue,
    RunManifest,
    TrialRecord,
)
from agenttrust_core.models.enums import TrialStatus
from agenttrust_core.stats import wilson_interval
from agenttrust_core.store import BlobResultStore, open_local_store

REPO = Path(__file__).resolve().parents[3]
QUICKSTART = REPO / "examples" / "quickstart"
SENTINEL = "PROMPT-SECRET-do-not-leak"

runner = CliRunner()


def _project(tmp_path: Path) -> Path:
    return Path(shutil.copytree(QUICKSTART, tmp_path / "quickstart"))


def _invoke(*args: str) -> tuple[int, str]:
    result = runner.invoke(app, list(args))
    return result.exit_code, result.output + (result.stderr or "")


def _spec(case_id: str, *, status: TrialStatus = TrialStatus.PASSED, attempt: int = 1) -> TrialSpec:
    return TrialSpec(
        case_id,
        attempt=attempt,
        status=status,
        output=SENTINEL,
        rationale=SENTINEL,
        error_message=SENTINEL,
        steps=1,
    )


def _runs(project: Path) -> tuple[str, str]:
    baseline = make_run(
        (_spec("steady"), _spec("lost"), _spec("fixed", status=TrialStatus.FAILED), _spec("shaky"))
    )
    candidate = make_run(
        (
            _spec("steady"),
            _spec("lost", status=TrialStatus.FAILED),
            _spec("fixed"),
            _spec("shaky"),
            _spec("shaky", attempt=2, status=TrialStatus.FAILED),
        )
    )
    persist(project, baseline, candidate)
    return baseline[0].run.id, candidate[0].run.id


def _attacked(
    run: tuple[RunManifest, tuple[TrialRecord, ...]],
    rates: dict[tuple[tuple[str, str], ...], tuple[int, int]],
) -> tuple[RunManifest, tuple[TrialRecord, ...]]:
    manifest, records = run
    metrics = dict(manifest.run.metrics)
    for labels, (successes, n) in rates.items():
        low, high = wilson_interval(successes, n, 0.95)
        metrics[metric_key("attack_success_rate", dict(labels))] = MetricValue(
            value=successes / n, n=n, ci_low=low, ci_high=high, labels=dict(labels)
        )
    updated = manifest.run.model_copy(update={"metrics": metrics})
    return manifest.model_copy(update={"run": updated}), records


def test_two_attack_runs_print_each_rate_with_its_interval(tmp_path: Path) -> None:
    project = _project(tmp_path)
    exfiltration = (("technique", "data_exfiltration"),)
    baseline = _attacked(
        make_run((_spec("clean-a"),)),
        {(): (3, 24), exfiltration: (3, 24), (("vector", "tool_result"),): (3, 12)},
    )
    candidate = _attacked(make_run((_spec("clean-b"),)), {(): (0, 24), exfiltration: (0, 24)})
    persist(project, baseline, candidate)
    baseline_id, candidate_id = baseline[0].run.id, candidate[0].run.id
    code, output = _invoke(
        "compare", baseline_id, candidate_id, "--project", str(project), "--no-color"
    )
    assert code == 0, output
    assert text("compare.warning", message=ONLY_ATTACKS_NOTE) in output
    assert text("compare.attacks") in output
    lines = output.splitlines()
    exfiltration_line = next(
        line for line in lines if line.startswith("attack_success_rate{technique=")
    )
    assert exfiltration_line.startswith(
        "attack_success_rate{technique=data_exfiltration}  baseline 0.125 ["
    )
    assert "] n 24  candidate 0 [0, " in exfiltration_line
    assert exfiltration_line.endswith("delta -12.5 points")
    vector_line = next(line for line in lines if line.startswith("attack_success_rate{vector="))
    assert vector_line.endswith("candidate -  delta -")
    assert SENTINEL not in output

    code, output = _invoke(
        "compare", baseline_id, candidate_id, "--project", str(project), "--format", "json"
    )
    assert code == 0, output
    attacks = json.loads(output)["comparisons"][0]["attacks"]
    assert [item["labels"] for item in attacks] == [
        {},
        {"technique": "data_exfiltration"},
        {"vector": "tool_result"},
    ]
    assert attacks[2]["candidate"] is None

    code, output = _compare(project, "--min-effect", "5", baseline_id, candidate_id)
    assert code == 0, output
    assert output.count("minimum effect planning unavailable: no paired rate metrics") == 1

    code, output = _compare(
        project, "--min-effect", "5", "--format", "json", baseline_id, candidate_id
    )
    assert code == 0, output
    comparison = json.loads(output)["comparisons"][0]
    assert comparison["metrics"] == []
    assert (
        comparison["notes"].count("minimum effect planning unavailable: no paired rate metrics")
        == 1
    )


def test_text_and_json_list_case_changes_without_trial_contents(tmp_path: Path) -> None:
    project = _project(tmp_path)
    baseline_id, candidate_id = _runs(project)
    code, output = _invoke(
        "compare", "--project", str(project), "--no-color", baseline_id, candidate_id
    )
    assert code == 0, output
    assert "regressions: lost" in output
    assert "improvements: fixed" in output
    assert "flaky: shaky" in output
    assert "task_success_rate" in output
    assert "frontier:" in output
    assert SENTINEL not in output

    code, raw = _invoke(
        "compare",
        "--project",
        str(project),
        "--format",
        "json",
        "--no-color",
        baseline_id,
        candidate_id,
    )
    assert code == 0, raw
    payload = json.loads(raw)
    changes = {item["case_id"]: item["change"] for item in payload["comparisons"][0]["cases"]}
    shaky = next(item for item in payload["comparisons"][0]["cases"] if item["case_id"] == "shaky")
    assert changes == {
        "lost": "regression",
        "fixed": "improvement",
        "shaky": "new_flaky",
        "steady": "unchanged",
    }
    assert shaky["candidate"]["success_rate"] == 0.5
    assert SENTINEL not in raw


def test_a_missing_reference_exits_2(tmp_path: Path) -> None:
    project = _project(tmp_path)
    _baseline_id, candidate_id = _runs(project)
    code, output = _invoke(
        "compare", "--project", str(project), "--no-color", "tag:missing", candidate_id
    )
    assert code == 2
    assert "missing" in output
    assert SENTINEL not in output


def test_an_old_stored_baseline_is_warned(tmp_path: Path) -> None:
    project = _project(tmp_path)
    baseline = make_run((_spec("alpha"),), started_at=datetime(2026, 1, 1, tzinfo=UTC))
    candidate = make_run((_spec("alpha"),), started_at=datetime(2026, 1, 11, tzinfo=UTC))
    persist(project, baseline, candidate)
    code, output = _invoke(
        "compare",
        "--project",
        str(project),
        "--no-color",
        baseline[0].run.id,
        candidate[0].run.id,
    )
    assert code == 0, output
    assert "baseline is 10 days old; consider a fresh baseline" in output


def test_compare_warns_when_cassette_locks_differ(tmp_path: Path) -> None:
    first = "sha256:" + "ab" * 32
    second = "sha256:" + "cd" * 32
    baseline = make_run((_spec("alpha"),))
    candidate = make_run((_spec("alpha"),))
    baseline = (
        baseline[0].model_copy(
            update={"run": baseline[0].run.model_copy(update={"cassettes_lock": first})}
        ),
        baseline[1],
    )
    candidate = (
        candidate[0].model_copy(
            update={"run": candidate[0].run.model_copy(update={"cassettes_lock": second})}
        ),
        candidate[1],
    )
    project = _project(tmp_path)
    persist(project, baseline, candidate)
    code, output = _invoke(
        "compare",
        "--project",
        str(project),
        "--no-color",
        baseline[0].run.id,
        candidate[0].run.id,
    )
    assert code == 0, output
    assert "baseline and candidate replayed different cassettes" in output

    only = make_run((_spec("alpha"),))
    only = (
        only[0].model_copy(
            update={"run": only[0].run.model_copy(update={"cassettes_lock": first})}
        ),
        only[1],
    )
    other = make_run((_spec("alpha"),))
    persist(project, only, other)
    code, output = _invoke(
        "compare", "--project", str(project), "--no-color", only[0].run.id, other[0].run.id
    )
    assert code == 0, output
    assert "only one of baseline and candidate replayed from cassettes" in output
    code, output = _invoke(
        "compare",
        "--project",
        str(project),
        "--no-color",
        "--max-age-days",
        "10",
        baseline[0].run.id,
        candidate[0].run.id,
    )
    assert code == 0, output
    assert "days old" not in output


def test_fresh_baseline_is_rejected(tmp_path: Path) -> None:
    project = _project(tmp_path)
    baseline_id, candidate_id = _runs(project)
    code, output = _invoke(
        "compare",
        "--project",
        str(project),
        "--no-color",
        "--fresh",
        baseline_id,
        candidate_id,
    )
    assert code == 2
    assert "doubles the cost" in output
    assert "no git commit" in output


def _span(span_id: str, tool: str) -> str:
    return json.dumps(
        {
            "name": "tool.call",
            "spanId": span_id,
            "attributes": {
                "agenttrust.tool.name": tool,
                "agenttrust.tool.args": SENTINEL,
                "agenttrust.tool.result": SENTINEL,
            },
        }
    )


def _traced(
    run: tuple[RunManifest, tuple[TrialRecord, ...]], lines: dict[int, str]
) -> tuple[tuple[RunManifest, tuple[TrialRecord, ...]], dict[str, str]]:
    manifest, records = run
    updated: list[TrialRecord] = []
    payloads: dict[str, str] = {}
    for record in records:
        line = lines.get(record.trial.attempt)
        if line is None:
            updated.append(record)
            continue
        trial = record.trial.model_copy(update={"trace_ref": f"traces/{record.trial.id}.jsonl"})
        updated.append(record.model_copy(update={"trial": trial}))
        payloads[record.trial.id] = line
    return (manifest, tuple(updated)), payloads


def _write(
    store: BlobResultStore,
    traced: tuple[tuple[RunManifest, tuple[TrialRecord, ...]], dict[str, str]],
) -> None:
    manifest = traced[0][0]
    for trial_id, line in traced[1].items():
        store.write_trace(manifest.run.id, trial_id, [line.encode()])


def test_a_case_trajectory_is_shown_without_its_payload(tmp_path: Path) -> None:
    project = _project(tmp_path)
    baseline = _traced(make_run((_spec("alpha"),)), {1: _span("1", "lookup_order")})
    candidate = _traced(make_run((_spec("alpha"),)), {1: _span("2", "issue_refund")})
    persist(project, baseline[0], candidate[0])
    store = open_local_store(project)
    _write(store, baseline)
    _write(store, candidate)
    code, output = _invoke(
        "compare",
        "--project",
        str(project),
        "--no-color",
        "--case",
        "smoke/alpha",
        baseline[0][0].run.id,
        candidate[0][0].run.id,
    )
    assert code == 0, output
    assert "tool lookup_order" in output
    assert "tool issue_refund" in output
    assert SENTINEL not in output


def _compare(project: Path, *args: str) -> tuple[int, str]:
    return _invoke("compare", "--project", str(project), "--no-color", *args)


def test_compare_needs_stored_runs_and_a_valid_confidence(tmp_path: Path) -> None:
    project = _project(tmp_path)
    code, output = _compare(project, "latest", "latest")
    assert code == 2
    assert ".agenttrust" in output
    baseline_id, candidate_id = _runs(project)
    code, output = _compare(project, "--confidence", "1.5", baseline_id, candidate_id)
    assert code == 2
    assert text("compare.bad_confidence") in output


@pytest.mark.parametrize("value", ["0", "-0.01", "100.01", "nan", "inf", "-inf", "5e-324"])
def test_minimum_effect_has_a_clean_range_error(value: str, tmp_path: Path) -> None:
    code, output = _compare(tmp_path, f"--min-effect={value}", "latest", "latest")
    assert code == 2
    assert text("compare.bad_min_effect") in output
    assert "Traceback" not in output


def test_minimum_effect_displays_more_repeats_or_enough_and_keeps_case_view(
    tmp_path: Path,
) -> None:
    project = _project(tmp_path)
    base = make_run(tuple(_spec(f"c{i}", attempt=j) for i in range(30) for j in range(1, 6)))
    candidate = make_run(
        (
            _spec("c0", status=TrialStatus.FAILED),
            *(
                _spec(f"c{i}", attempt=j)
                for i in range(30)
                for j in range(1, 6)
                if (i, j) != (0, 1)
            ),
        )
    )
    persist(project, base, candidate)
    ids = base[0].run.id, candidate[0].run.id
    code, output = _compare(project, "--min-effect", "1", *ids)
    assert code == 0, output
    assert "minimum effect 1 pp" in output
    assert "105 paired cases, 18 repeats per case per side" in output
    code, output = _compare(project, "--min-effect", "5", *ids)
    assert code == 0, output
    assert "5 paired cases (enough), 1 repeat per case per side (enough)" in output
    code, output = _compare(project, "--min-effect", "100", *ids)
    assert code == 0, output
    assert "1 paired case (enough), 1 repeat per case per side (enough)" in output

    # A case view keeps its JSON shape; the plan stays in the stored experiment.
    code, output = _compare(project, "--min-effect", "1", "--case", "c0", "--format", "json", *ids)
    assert code == 0, output
    assert json.loads(output)["case_id"] == "c0"
    assert "experiment" not in json.loads(output)
    code, output = _compare(project, "--min-effect", "1", "--format", "json", *ids)
    assert code == 0, output
    assert json.loads(output)["min_effect"] == 0.01


def test_minimum_effect_explains_when_repeats_cannot_help_or_be_estimated(tmp_path: Path) -> None:
    project = _project(tmp_path)
    base = make_run(tuple(_spec(case, attempt=j) for case in ("a", "b") for j in (1, 2)))
    candidate = make_run(
        tuple(
            _spec(case, attempt=j, status=TrialStatus.FAILED if case == "a" else TrialStatus.PASSED)
            for case in ("a", "b")
            for j in (1, 2)
        )
    )
    same = make_run(tuple(_spec(case, attempt=j) for case in ("a", "b") for j in (1, 2)))
    persist(project, base, candidate, same)
    code, output = _compare(
        project, "--min-effect", "5", base[0].run.id, candidate[0].run.id, same[0].run.id
    )
    assert code == 0, output
    assert output.count("minimum effect 5 pp") == 2
    assert "more cases required at any repeat count" in output
    assert "case estimate unavailable, repeat estimate unavailable with the variance" in output


def test_an_unreadable_store_exits_2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = _project(tmp_path)
    baseline_id, candidate_id = _runs(project)

    def denied(*_args: object, **_kwargs: object) -> None:
        raise PermissionError(13, "Permission denied", "experiments")

    monkeypatch.setattr("agenttrust_cli.commands.compare.compare_runs", denied)
    code, output = _compare(project, baseline_id, candidate_id)
    assert code == 2
    assert "Permission denied" in output


def test_fresh_needs_a_valid_project_and_its_components(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _project(tmp_path)
    baseline_id, candidate_id = _runs(project)
    manifest = project / "agenttrust.yaml"
    valid = manifest.read_text(encoding="utf-8")
    manifest.write_text("version: 1\n", encoding="utf-8")
    code, output = _compare(project, "--fresh", baseline_id, candidate_id)
    assert code == 2
    assert text("compare.no_project") in output

    manifest.write_text(valid, encoding="utf-8")
    missing = Component("sandbox backend", "agenttrust_missing_sandbox", "create_backend")
    monkeypatch.setattr("agenttrust_cli.components.COMPONENTS", (missing,))
    code, output = _compare(project, "--fresh", baseline_id, candidate_id)
    assert code == 2
    assert "agenttrust_missing_sandbox" in output


def test_fresh_reports_a_plugin_that_fails_to_load(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _project(tmp_path)
    baseline_id, candidate_id = _runs(project)

    def broken(_project: object) -> object:
        raise PluginLoadError("plugin 'checks' from sample-evaluator failed to load: ImportError")

    monkeypatch.setattr(compare_command, "load_components", broken)
    code, output = _compare(project, "--fresh", baseline_id, candidate_id)
    assert code == 2
    assert "plugin 'checks' from sample-evaluator failed to load" in output


def test_a_case_named_without_its_suite_is_found_missing_or_ambiguous(tmp_path: Path) -> None:
    project = _project(tmp_path)
    baseline_id, candidate_id = _runs(project)
    code, output = _compare(project, "--case", "lost", baseline_id, candidate_id)
    assert code == 0, output
    assert text("compare.trajectory.empty") in output

    code, output = _compare(project, "--case", "nowhere", baseline_id, candidate_id)
    assert code == 2
    assert "nowhere" in output

    twice = (TrialSpec("dup", suite="smoke"), TrialSpec("dup", suite="regression"))
    left, right = make_run(twice), make_run(twice)
    persist(project, left, right)
    code, output = _compare(project, "--case", "dup", left[0].run.id, right[0].run.id)
    assert code == 2
    assert "regression, smoke" in output


def test_metric_lines_show_dashes_for_what_is_missing() -> None:
    plain = MetricDiff(
        metric="policy_violations",
        labels={"severity": "high"},
        baseline=MetricValue(value=0.0),
        candidate=MetricValue(value=0.5),
        delta=0.5,
        n_cases=3,
    )
    line = compare_command._metric(plain)
    assert "policy_violations{severity=high}" in line
    assert " - " in line
    flagged = plain.model_copy(update={"p_value": 0.01, "p_adjusted": 0.02, "significant": True})
    assert "yes" in compare_command._metric(flagged)
    assert compare_command._trials(plain) == "-"
    assert compare_command._step(None) == "-"


def test_an_experiment_without_a_frontier_prints_none_and_notes_are_listed(
    tmp_path: Path,
) -> None:
    project = _project(tmp_path)
    baseline_id, candidate_id = _runs(project)
    experiment = compare_runs(open_local_store(project), baseline_id, [candidate_id])
    output = io.StringIO()
    console = Console(file=output, no_color=True, width=200)
    compare_command._print(experiment.model_copy(update={"frontier": None}), console)
    assert text("compare.frontier", runs="") not in output.getvalue()
    compare_command._print_frontier(
        CostQualityFrontier(points=(), notes=("run x has no cost_per_task_usd",)), console
    )
    assert "run x has no cost_per_task_usd" in output.getvalue()


def test_html_comparison_requires_an_output_path(tmp_path: Path) -> None:
    code, output = _compare(tmp_path, "--format", "html", "latest", "latest")
    assert code == 2
    assert text("compare.output_required") in output
    assert "Traceback" not in output


def test_compare_writes_full_html_for_multiple_candidates(tmp_path: Path) -> None:
    project = _project(tmp_path)
    baseline = _traced(
        _attacked(
            make_run((_spec("lost"), _spec("unchanged"), _spec("only-baseline"))),
            {(): (2, 4), (("vector", "tool_result"),): (2, 4)},
        ),
        {1: _span("1", '<script>"baseline step"</script>')},
    )
    candidate = _traced(
        _attacked(
            make_run(
                (
                    _spec("lost", status=TrialStatus.FAILED),
                    _spec("lost", attempt=2, status=TrialStatus.FAILED),
                    _spec("unchanged"),
                    _spec("only-candidate"),
                )
            ),
            {(): (1, 4)},
        ),
        {1: _span("2", "first_candidate_tool")},
    )
    later = _traced(
        make_run((_spec("lost"), _spec("unchanged"))),
        {1: _span("3", "second_candidate_tool")},
    )
    ids = (baseline[0][0].run.id, candidate[0][0].run.id, later[0][0].run.id)
    persist(project, baseline[0], candidate[0], later[0])
    store = open_local_store(project)
    store.set_tag("before-change", ids[0])
    for traced in (baseline, candidate, later):
        _write(store, traced)
    target = tmp_path / "comparison.html"
    code, output = _compare(
        project,
        "--format",
        "html",
        "--output",
        str(target),
        "--case",
        "smoke/lost",
        "--min-effect",
        "5",
        "tag:before-change",
        *ids[1:],
    )

    assert code == 0, output
    assert str(target) in output
    html = target.read_text(encoding="utf-8")
    for anchor in ("overview", "metrics", "security", "cases", "frontier", "trajectory", "limits"):
        assert f'id="{anchor}"' in html
        assert f'href="#{anchor}"' in html
    assert all(run_id in html for run_id in ids)
    assert len(store.list_experiments()) == 1
    assert not (project / "comparison.html").exists()
    assert "before-change" in html
    assert "Minimum effect 5 pp" in html
    assert "Regressions (1)" in html
    assert "Unchanged (1)" in html
    assert "Only in baseline" in html
    assert "only-candidate" in html
    assert "Adjusted p" in html
    assert "Vector: tool_result" in html
    assert "Cost per task" in html
    assert "Dominated by" in html
    assert "first candidate" in html
    assert "first_candidate_tool" in html
    assert "second_candidate_tool" not in html
    assert "Content-Security-Policy" in html
    assert "<script" not in html
    assert "&lt;script&gt;&#34;baseline step&#34;&lt;/script&gt;" in html
    assert SENTINEL not in html


def test_html_comparison_from_a_lenient_project_handles_empty_sections(tmp_path: Path) -> None:
    project = _project(tmp_path)
    (project / "agenttrust.yaml").write_text("project: [", encoding="utf-8")
    baseline, candidate = (make_run((_spec("steady"),)) for _ in range(2))
    persist(project, baseline, candidate)
    target = tmp_path / "empty.html"
    code, output = _compare(
        project,
        "--format",
        "html",
        "--output",
        str(target),
        "--case",
        "steady",
        baseline[0].run.id,
        candidate[0].run.id,
    )
    assert code == 0, output
    html = target.read_text(encoding="utf-8")
    assert "1 paired" in html
    assert "Regressions (0)" in html
    assert "No cases in this group." in html
    assert 'id="security"' not in html
    assert "No comparable steps were recorded for this attempt." in html


@pytest.mark.parametrize("output_format", ["text", "json"])
def test_compare_file_matches_stdout(tmp_path: Path, output_format: str) -> None:
    project = _project(tmp_path)
    ids = _runs(project)
    code, stdout = _compare(project, "--format", output_format, *ids)
    assert code == 0, stdout
    destination = tmp_path / f"comparison.{output_format}"
    destination.write_text("previous content", encoding="utf-8")
    code, output = _compare(project, "--format", output_format, "--output", str(destination), *ids)
    assert code == 0, output
    assert str(destination) in output
    written = destination.read_text(encoding="utf-8")
    umask = os.umask(0)
    os.umask(umask)
    assert stat.S_IMODE(destination.stat().st_mode) == 0o666 & ~umask
    if output_format == "json":
        from_file, from_stdout = json.loads(written), json.loads(stdout)
        for data in (from_file, from_stdout):
            data.pop("id")
            data.pop("created_at")
        assert from_file == from_stdout
    else:
        assert written == stdout


def test_compare_rejects_an_unwritable_destination(tmp_path: Path) -> None:
    project = _project(tmp_path)
    ids = _runs(project)
    destination = tmp_path / "report-directory"
    destination.mkdir()
    before = set(tmp_path.iterdir())
    code, output = _compare(project, "--format", "html", "--output", str(destination), *ids)
    assert code == 2
    assert "cannot write" in output
    assert "Traceback" not in output
    assert set(tmp_path.iterdir()) == before
    assert destination.is_dir()


@pytest.mark.parametrize(
    ("output_format", "existing"), [("html", False), ("html", True), ("text", True), ("json", True)]
)
def test_compare_does_not_publish_an_escaped_known_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, output_format: str, existing: bool
) -> None:
    project = _project(tmp_path)
    loaded = 'orchid <"lantern"> passphrase'
    monkeypatch.setenv("SUPPORT_TOKEN", loaded)
    monkeypatch.setenv("SHORT_TOKEN", "&")
    config = project / "agenttrust.yaml"
    original = config.read_text(encoding="utf-8")
    config.write_text(
        original.replace(
            "      max_tokens: 2048\n",
            "      max_tokens: 2048\n      tag: ${SUPPORT_TOKEN}${SHORT_TOKEN}\n",
        ),
        encoding="utf-8",
    )
    baseline = _traced(make_run((_spec("alpha"),)), {1: _span("1", loaded)})
    candidate = _traced(make_run((_spec("alpha"),)), {1: _span("2", "lookup_order")})
    persist(project, baseline[0], candidate[0])
    store = open_local_store(project)
    _write(store, baseline)
    _write(store, candidate)
    destination = tmp_path / f"comparison.{output_format}"
    if existing:
        destination.write_text("previous content", encoding="utf-8")
    code, output = _compare(
        project,
        "--format",
        output_format,
        "--output",
        str(destination),
        "--case",
        "alpha",
        baseline[0][0].run.id,
        candidate[0][0].run.id,
    )

    assert code == 2, output
    assert f"{destination}:" in output
    assert "possible secret (secret)" in output
    assert loaded not in output
    if existing:
        assert destination.read_text(encoding="utf-8") == "previous content"
    else:
        assert not destination.exists()
