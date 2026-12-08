"""``agenttrust validate``: output, exit codes, environment modes and colors."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from typer.testing import CliRunner

from agenttrust_cli.main import app
from agenttrust_cli.messages import CATALOG, count, text

REPO = Path(__file__).resolve().parents[3]
QUICKSTART = REPO / "examples" / "quickstart"
REPORT_SCHEMA = REPO / "schemas" / "domain" / "validate-report.v1.schema.json"

runner = CliRunner()


@pytest.fixture(autouse=True)
def _plain_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("CI", "NO_COLOR", "FORCE_COLOR", "AGENT_MODEL", "JUDGE_MODEL", "BUDGET_USD"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def project(tmp_path: Path) -> Path:
    """A copy of the quickstart example that tests can break."""
    return Path(shutil.copytree(QUICKSTART, tmp_path / "quickstart"))


def _edit(path: Path, old: str, new: str) -> None:
    content = path.read_text(encoding="utf-8")
    assert old in content
    path.write_text(content.replace(old, new, 1), encoding="utf-8")


def _validate(*args: str, env: dict[str, str] | None = None) -> tuple[int, str]:
    result = runner.invoke(app, ["validate", *args], env=env)
    return result.exit_code, result.output


# ---------------------------------------------------------------- results


def test_valid_project_exits_0() -> None:
    code, output = _validate("--project", str(QUICKSTART))
    assert code == 0
    assert output == "0 errors, 0 warnings in 8 files\n"


def test_errors_are_printed_like_a_compiler_and_exit_1(project: Path) -> None:
    _edit(project / "agenttrust.yaml", "\nagent:\n", "\nagnet:\n")
    code, output = _validate("--project", str(project))
    assert code == 1
    assert (
        f"{project.resolve()}/agenttrust.yaml:5:1: error[CFG-003] unknown field 'agnet'" in output
    )
    assert "  hint: did you mean 'agent'?" in output
    assert output.endswith("\n2 errors, 0 warnings in 8 files\n")


def test_paths_are_relative_to_the_current_directory(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _edit(project / "agenttrust.yaml", "\nagent:\n", "\nagnet:\n")
    monkeypatch.chdir(project.parent)
    _, output = _validate("--project", "quickstart")
    assert any(
        line.startswith("quickstart/agenttrust.yaml:5:1: error[CFG-003]")
        for line in output.splitlines()
    )


def test_project_is_found_from_a_subdirectory(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(QUICKSTART / "suites")
    code, output = _validate()
    assert code == 0
    assert "in 8 files" in output


def test_invalid_cel_is_a_compiler_error(project: Path) -> None:
    _edit(
        project / "policies" / "default.yaml",
        "    when: \"!history.tool_calls.exists(c, c.name == 'verify_identity' "
        '&& c.result.verified == true)"',
        '    when: "call.nam =="',
    )
    code, output = _validate("--project", str(project), "--format", "json")
    assert code == 1
    report = json.loads(output)
    issue = next(item for item in report["issues"] if item["code"] == "CFG-015")
    assert issue["file"] == "policies/default.yaml"
    assert issue["path"] == "policies[0].when"
    assert "refund-requires-verification" in issue["message"]
    line = (project / "policies" / "default.yaml").read_text(encoding="utf-8").splitlines()
    assert "call.nam" in line[issue["line"] - 1]


def test_unknown_cel_name_suggests_a_fix(project: Path) -> None:
    _edit(project / "policies" / "default.yaml", "history.tool_calls", "hisotry.tool_calls")
    code, output = _validate("--project", str(project), "--format", "json")
    assert code == 1
    report = json.loads(output)
    issue = next(item for item in report["issues"] if item["code"] == "CFG-016")
    assert issue["suggestion"] == "did you mean 'history'?"
    assert issue["path"] == "policies[0].when"
    text_code, text = _validate("--project", str(project))
    assert text_code == 1
    assert "error[CFG-016] unknown name 'hisotry'" in text


def test_unevaluated_scope_warns_without_failing(project: Path) -> None:
    _edit(
        project / "policies" / "default.yaml",
        "    scope: tool_call\n    match: { tool: send_email }\n",
        "    scope: step\n",
    )
    code, output = _validate("--project", str(project))
    assert code == 0
    assert "warning[CFG-W06]" in output
    assert "scope 'step' is not evaluated" in output
    assert output.endswith("0 errors, 1 warning in 8 files\n")


def test_warnings_do_not_fail(project: Path) -> None:
    _edit(
        project / "agenttrust.yaml",
        "      max_tokens: 2048\n",
        "      max_tokens: 2048\n      temprature: 1\n",
    )
    code, output = _validate("--project", str(project))
    assert code == 0
    assert "warning[CFG-W01] unrecognized model parameter 'temprature'" in output
    assert output.endswith("0 errors, 1 warning in 8 files\n")


def test_issue_without_a_position(project: Path) -> None:
    (project / "suites" / "functional.yaml").write_text("", encoding="utf-8")
    code, output = _validate("--project", str(project))
    assert code == 1
    assert f"{project.resolve()}/suites/functional.yaml: error[CFG-005] the file is empty" in output


def test_json_output_matches_the_published_schema(project: Path) -> None:
    validator = Draft202012Validator(json.loads(REPORT_SCHEMA.read_text(encoding="utf-8")))
    code, output = _validate("--project", str(QUICKSTART), "--format", "json")
    assert code == 0
    report = json.loads(output)
    validator.validate(report)
    assert report == {"ok": True, "summary": {"errors": 0, "warnings": 0, "files": 8}, "issues": []}

    _edit(project / "agenttrust.yaml", "\nagent:\n", "\nagnet:\n")
    code, output = _validate("--project", str(project), "--format", "json")
    assert code == 1
    report = json.loads(output)
    validator.validate(report)
    assert report["ok"] is False
    assert report["issues"][1]["file"] == "agenttrust.yaml"  # relative to the project root
    assert report["issues"][1]["code"] == "CFG-003"


# ---------------------------------------------------------------- environment errors


def test_missing_project_exits_2_and_explains_how_to_create_one(tmp_path: Path) -> None:
    code, output = _validate("--project", str(tmp_path))
    assert code == 2
    assert f"error: no agenttrust.yaml found in {tmp_path} or any parent directory" in output
    assert "hint: create a project with 'agenttrust init'" in output


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="needs file permissions")
def test_unreadable_file_exits_2(project: Path) -> None:
    suite = project / "suites" / "functional.yaml"
    suite.chmod(0)
    try:
        code, output = _validate("--project", str(project))
    finally:
        suite.chmod(0o644)
    assert code == 2
    assert "error: cannot read" in output
    assert "Permission denied" in output


def test_strict_and_lenient_together_is_a_usage_error() -> None:
    code, output = _validate("--project", str(QUICKSTART), "--strict-env", "--lenient-env")
    assert code == 2
    assert "use either --strict-env or --lenient-env, not both" in output


# ---------------------------------------------------------------- variables


@pytest.fixture
def unset_variable(project: Path) -> Path:
    _edit(project / "agenttrust.yaml", "${BUDGET_USD:-2.00}", "${BUDGET_USD}")
    return project


def test_unset_variable_is_a_warning_outside_ci(unset_variable: Path) -> None:
    code, output = _validate("--project", str(unset_variable))
    assert code == 0
    assert "warning[CFG-012] variable 'BUDGET_USD' is not set" in output


def test_unset_variable_is_an_error_in_ci(unset_variable: Path) -> None:
    code, output = _validate("--project", str(unset_variable), env={"CI": "true"})
    assert code == 1
    assert "error[CFG-012] variable 'BUDGET_USD' is not set" in output


def test_env_flags_override_the_ci_default(unset_variable: Path) -> None:
    assert _validate("--project", str(unset_variable), "--strict-env")[0] == 1
    assert _validate("--project", str(unset_variable), "--lenient-env", env={"CI": "true"})[0] == 0


def test_variables_come_from_the_environment(unset_variable: Path) -> None:
    code, _ = _validate("--project", str(unset_variable), env={"CI": "1", "BUDGET_USD": "3.50"})
    assert code == 0


def test_a_secret_in_a_plain_field_is_refused(project: Path) -> None:
    filled = "hidden-token"
    _edit(project / "agenttrust.yaml", "project: quickstart\n", "project: ${secret:TM_TOKEN}\n")
    code, output = _validate("--project", str(project), env={"TM_TOKEN": filled})
    assert code != 0
    assert "error[CFG-017]" in output
    assert "variable 'TM_TOKEN' is a secret and cannot be used in 'project'" in output
    assert filled not in output


# ---------------------------------------------------------------- colors


def _broken(project: Path) -> Path:
    _edit(project / "agenttrust.yaml", "\nagent:\n", "\nagnet:\n")
    return project


def test_colors_when_the_terminal_supports_them(project: Path) -> None:
    _, output = _validate("--project", str(_broken(project)), env={"FORCE_COLOR": "1"})
    assert "\x1b[" in output


@pytest.mark.parametrize(
    ("args", "env"),
    [(["--no-color"], {"FORCE_COLOR": "1"}), ([], {"FORCE_COLOR": "1", "NO_COLOR": "1"}), ([], {})],
)
def test_no_ansi_codes_without_colors(project: Path, args: list[str], env: dict[str, str]) -> None:
    _, output = _validate("--project", str(_broken(project)), *args, env=env)
    assert "error[CFG-003]" in output
    assert "\x1b" not in output


# ---------------------------------------------------------------- catalog


def test_counts_use_singular_and_plural() -> None:
    assert [count("error", n) for n in (0, 1, 2)] == ["0 errors", "1 error", "2 errors"]
    assert count("file", 1) == "1 file"
    assert text("issue.hint", suggestion="x") == "  hint: x"


def test_catalog_is_english_text() -> None:
    for key, value in CATALOG.items():
        assert value.strip(), key
        assert value.isascii(), key
