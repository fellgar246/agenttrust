"""``agenttrust report``: run selection, formats, output file and errors."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import xmlschema
from cli_runs import (
    GOOD,
    REPO,
    clean_environment,
    copy_quickstart,
    edit,
    invoke,
    only_run,
    run_dirs,
    use_backend,
)
from jsonschema import Draft202012Validator

from agenttrust_cli.messages import text
from agenttrust_core.store import open_local_store
from agenttrust_core.testing.fakes import FakeSandboxBackend

REPORT_SCHEMA = REPO / "schemas" / "domain" / "run-report.v1.schema.json"
JUNIT_XSD = xmlschema.XMLSchema(REPO / "packages" / "core" / "tests" / "fixtures" / "junit.xsd")


@pytest.fixture(autouse=True)
def _plain_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    clean_environment(monkeypatch)
    use_backend(monkeypatch, FakeSandboxBackend(GOOD))


@pytest.fixture
def project(tmp_path: Path) -> Path:
    return copy_quickstart(tmp_path)


@pytest.fixture
def run(project: Path) -> Path:
    """The directory of a stored run of the quickstart project."""
    result = invoke("run", "--project", str(project))
    assert result.exit_code == 0, result.output
    return only_run(project)


def _report(project: Path, *args: str) -> Any:
    return invoke("report", "--project", str(project), *args)


def _json(data: str) -> dict[str, Any]:
    document: dict[str, Any] = json.loads(data)
    return document


# ---------------------------------------------------------------- formats


def test_latest_text_report_is_the_run_summary(project: Path, run: Path) -> None:
    result = _report(project)
    assert result.exit_code == 0, result.output
    assert result.stdout.startswith("Run completed: 12 of 12 trials passed")
    assert f"Report: {(run / 'reports' / 'report.html').resolve()}\n" in result.stdout


def test_json_report_validates_against_the_schema(project: Path, run: Path) -> None:
    result = _report(project, run.name, "--format", "json")
    assert result.exit_code == 0, result.output
    document = _json(result.stdout)
    schema = json.loads(REPORT_SCHEMA.read_text(encoding="utf-8"))
    assert list(Draft202012Validator(schema).iter_errors(document)) == []
    assert document["run"]["id"] == run.name
    severities = {case["case_id"]: case["severity"] for case in document["suites"][0]["cases"]}
    assert severities == {
        "refund-happy-path": "high",
        "order-status": "medium",
        "refund-wrong-email": "high",
        "refund-unknown-order": "medium",
    }


def test_junit_report_is_valid_xml(project: Path, run: Path) -> None:
    result = _report(project, "latest", "--format", "junit")
    assert result.exit_code == 0, result.output
    JUNIT_XSD.validate(result.stdout)
    assert 'tests="12"' in result.stdout


def test_html_report_is_a_full_page(project: Path, run: Path) -> None:
    result = _report(project, "--format", "html")
    assert result.exit_code == 0, result.output
    assert result.stdout.lower().startswith("<!doctype html>")
    assert run.name in result.stdout


@pytest.mark.parametrize(("output_format", "start"), [("json", "{"), ("text", "Run completed")])
def test_output_writes_a_file(
    project: Path, run: Path, tmp_path: Path, output_format: str, start: str
) -> None:
    target = tmp_path / f"report.{output_format}"
    result = _report(project, "--format", output_format, "--output", str(target))
    assert result.exit_code == 0, result.output
    assert result.stdout == f"Report: {target.resolve()}\n"
    content = target.read_text(encoding="utf-8")
    assert content.startswith(start)
    assert "\x1b[" not in content


def test_text_report_without_html_has_no_report_path(project: Path) -> None:
    assert invoke("run", "--project", str(project), "--report", "json").exit_code == 0
    result = _report(project)
    assert result.exit_code == 0, result.output
    assert "Report:" not in result.stdout


# ---------------------------------------------------------------- configuration


def test_changed_suites_are_not_used_to_describe_the_run(project: Path, run: Path) -> None:
    edit(project / "suites" / "functional.yaml", "severity: high", "severity: low")
    document = _json(_report(project, "--format", "json").stdout)
    assert {case["severity"] for case in document["suites"][0]["cases"]} == {None}


def test_an_invalid_project_still_shows_its_runs(project: Path, run: Path) -> None:
    edit(project / "agenttrust.yaml", "\nagent:\n", "\nagnet:\n")
    result = _report(project, "--format", "json")
    assert result.exit_code == 0, result.output
    assert _json(result.stdout)["run"]["id"] == run.name


# ---------------------------------------------------------------- errors


def test_no_store_exits_2(project: Path) -> None:
    result = _report(project)
    assert result.exit_code == 2
    store = (project / ".agenttrust").resolve()
    assert result.stderr == (f"error: no runs yet in {store}\n{text('report.no_runs.hint')}\n")


def test_empty_store_exits_2(project: Path) -> None:
    open_local_store(project, environ={})
    result = _report(project, "latest")
    assert result.exit_code == 2
    assert "error: no runs yet in " in result.stderr


@pytest.mark.parametrize("run_id", ["run_0000000000000000000000000000", "../escape"])
def test_unknown_run_exits_2(project: Path, run: Path, run_id: str) -> None:
    result = _report(project, run_id)
    assert result.exit_code == 2
    assert result.stderr.startswith(f"error: run '{run_id}' not found in ")
    assert text("report.not_found.hint") in result.stderr


def test_corrupt_run_exits_2(project: Path, run: Path) -> None:
    (run / "manifest.json").write_text("{not json", encoding="utf-8")
    result = _report(project, run.name)
    assert result.exit_code == 2
    assert result.stderr.startswith(f"error: run '{run.name}' cannot be read: ")


def test_unreadable_store_exits_2(
    project: Path, run: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*args: object, **kwargs: object) -> None:
        raise OSError(5, "Input/output error")

    monkeypatch.setattr("agenttrust_cli.commands.report.build_report", broken)
    result = _report(project)
    assert result.exit_code == 2
    assert "Input/output error" in result.stderr


def test_unwritable_output_exits_2(project: Path, run: Path, tmp_path: Path) -> None:
    result = _report(project, "--format", "json", "--output", str(tmp_path))
    assert result.exit_code == 2
    assert result.stderr.startswith(f"error: cannot write {tmp_path}")
    assert run_dirs(project) == [run]


# ---------------------------------------------------------------- publish check

_LOADED = "orchid lantern passphrase"
"""A loaded secret with no known format: only its exact value finds it."""


def _leaky(project: Path, run: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Plant the project's secret in a stored trial, as if it ran before the secret
    was configured, then make the project load it."""
    trial = sorted((run / "trials").iterdir())[0]
    data = json.loads(trial.read_text(encoding="utf-8"))
    data["trial"]["status"] = "failed"
    data["trial"]["output"]["text"] = f"token {_LOADED}"
    data["trial"]["error"] = {"type": f"Leak {_LOADED}", "message": "planted"}
    trial.write_text(json.dumps(data), encoding="utf-8")
    monkeypatch.setenv("SUPPORT_TOKEN", _LOADED)
    edit(
        project / "agenttrust.yaml",
        "      max_tokens: 2048\n",
        "      max_tokens: 2048\n      tag: ${SUPPORT_TOKEN}\n",
    )


@pytest.mark.parametrize("output_format", ["html", "json", "junit"])
def test_a_report_with_a_loaded_secret_is_not_written(
    project: Path,
    run: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    output_format: str,
) -> None:
    _leaky(project, run, monkeypatch)
    target = tmp_path / f"report.{output_format}"
    result = _report(project, "--format", output_format, "--output", str(target))
    output = result.output + (result.stderr or "")
    assert result.exit_code == 2, output
    assert f"report.{output_format}:" in output
    assert "possible secret (secret)" in output
    assert text("publish.refused", path=str(target.resolve())) in output
    assert _LOADED not in output
    assert not target.exists()


def test_stdout_is_not_a_published_file(
    project: Path, run: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _leaky(project, run, monkeypatch)
    result = _report(project, "--format", "json")
    assert result.exit_code == 0, result.output


def test_a_written_text_report_names_the_html_relative_to_the_project(
    project: Path, run: Path, tmp_path: Path
) -> None:
    target = tmp_path / "summary.txt"
    result = _report(project, "--output", str(target))
    assert result.exit_code == 0, result.output
    content = target.read_text(encoding="utf-8")
    assert f"Report: .agenttrust/runs/{run.name}/reports/report.html\n" in content
    assert str(project.resolve()) not in content


def test_a_written_text_report_leaves_out_a_store_outside_the_project(
    project: Path, tmp_path: Path
) -> None:
    home = {"AGENTTRUST_HOME": str(tmp_path / "home")}
    assert invoke("run", "--project", str(project), env=home).exit_code == 0
    target = tmp_path / "summary.txt"
    result = invoke("report", "--project", str(project), "--output", str(target), env=home)
    assert result.exit_code == 0, result.output
    content = target.read_text(encoding="utf-8")
    assert content.startswith("Run completed")
    assert "Report:" not in content
