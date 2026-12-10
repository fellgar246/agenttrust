"""``agenttrust run``: exit codes, reports, run log, filters, sandbox profile and signals."""

from __future__ import annotations

import dataclasses
import io
import json
import signal
import threading
from collections.abc import Callable
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from cli_runs import (
    GOOD,
    QUICKSTART_TRIALS,
    clean_environment,
    copy_quickstart,
    edit,
    invoke,
    manifest,
    only_run,
    run_dirs,
    use_backend,
)
from rich.console import Console

from agenttrust_cli.commands.run import RUN_LOG, SignalStop, parse_formats
from agenttrust_cli.components import Component
from agenttrust_cli.messages import text
from agenttrust_core.evaluators import create_evaluator
from agenttrust_core.harness import HarnessComponents
from agenttrust_core.models.enums import SandboxProfile
from agenttrust_core.models.execution import AgentInvocation, AgentOutcome
from agenttrust_core.redaction import REDACTED
from agenttrust_core.reporting import ReportFormat
from agenttrust_core.reporting.build import POLICIES_DISABLED_NOTE
from agenttrust_core.testing.fakes import FakeSandboxBackend, NoPolicies, ScriptedAgent

SECRET = "sk-proj-AT-CANARY-" + "run7c1d0e5f93a2"


@pytest.fixture(autouse=True)
def _plain_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    clean_environment(monkeypatch)


@pytest.fixture
def project(tmp_path: Path) -> Path:
    return copy_quickstart(tmp_path)


@pytest.fixture
def backend(monkeypatch: pytest.MonkeyPatch) -> FakeSandboxBackend:
    fake = FakeSandboxBackend(GOOD)
    use_backend(monkeypatch, fake)
    return fake


def _with_agent(
    monkeypatch: pytest.MonkeyPatch, agent: ScriptedAgent | Callable[..., ScriptedAgent]
) -> FakeSandboxBackend:
    fake = FakeSandboxBackend(agent)
    use_backend(monkeypatch, fake)
    return fake


# ---------------------------------------------------------------- exit codes


@pytest.mark.usefixtures("backend")
def test_every_trial_passed_exits_0_with_reports_and_summary(project: Path) -> None:
    result = invoke("run", "--project", str(project))
    assert result.exit_code == 0, result.output
    run = only_run(project)
    assert sorted(path.name for path in (run / "reports").iterdir()) == [
        "junit.xml",
        "report.html",
        "report.json",
    ]
    assert result.stdout.startswith("Run completed: 12 of 12 trials passed")
    assert "  functional: 12/12 passed" in result.stdout
    html = run / "reports" / "report.html"
    assert f"Report: {html.resolve()}\n" in result.stdout
    stored = manifest(run)["run"]
    assert stored["status"] == "completed"
    assert stored["trigger"] == "local"
    assert stored["counts"]["passed"] == QUICKSTART_TRIALS


@pytest.mark.usefixtures("backend")
def test_without_policies_the_run_is_marked_and_says_so(project: Path) -> None:
    result = invoke("run", "--project", str(project), "--without-policies")
    assert result.exit_code == 0, result.output
    assert f"warning: {POLICIES_DISABLED_NOTE}\n" in result.stdout
    assert manifest(only_run(project))["run"]["policies_disabled"] is True


@pytest.mark.usefixtures("backend")
def test_a_run_with_its_policies_is_not_marked(project: Path) -> None:
    result = invoke("run", "--project", str(project))
    assert result.exit_code == 0, result.output
    assert POLICIES_DISABLED_NOTE not in result.stdout
    assert manifest(only_run(project))["run"]["policies_disabled"] is False


def test_the_real_evaluator_reports_what_it_did_not_evaluate(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def components(loaded: Any) -> HarnessComponents:
        return HarnessComponents(
            sandbox=FakeSandboxBackend(GOOD),
            evaluator=create_evaluator(loaded),
            policies=NoPolicies(),
        )

    monkeypatch.setattr("agenttrust_cli.commands.run.load_components", components)
    result = invoke("run", "--project", str(project))
    assert result.exit_code == 0, result.output
    assert (
        "warning: llm_judge expectations were not evaluated in 3 trial(s): judge 'default' "
        "uses the model provider 'anthropic', which is not installed (installed: "
    ) in " ".join(result.stdout.split())


@pytest.mark.parametrize(
    ("agent", "status"),
    [
        (ScriptedAgent(), "failed"),  # never looks the order up
        (dataclasses.replace(GOOD, outcome=AgentOutcome.AGENT_ERROR), "failed"),
        (dataclasses.replace(GOOD, outcome=AgentOutcome.TIMEOUT), "timeout"),
    ],
)
def test_failed_or_timed_out_trials_exit_1(
    project: Path, monkeypatch: pytest.MonkeyPatch, agent: ScriptedAgent, status: str
) -> None:
    _with_agent(monkeypatch, agent)
    result = invoke("run", "--project", str(project))
    assert result.exit_code == 1, result.output
    stored = manifest(only_run(project))["run"]
    assert stored["status"] == "completed"
    assert stored["counts"][status] > 0


def test_a_run_failed_by_platform_errors_exits_1(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _with_agent(monkeypatch, dataclasses.replace(GOOD, outcome=AgentOutcome.INFRA_ERROR))
    result = invoke("run", "--project", str(project), "--retries", "0")
    assert result.exit_code == 1
    assert result.stdout.startswith("Run failed: 0 of 0 trials passed, 12 did not run")
    assert manifest(only_run(project))["run"]["status"] == "failed"


def test_configuration_errors_are_printed_and_exit_2(project: Path) -> None:
    edit(project / "agenttrust.yaml", "\nagent:\n", "\nagnet:\n")
    result = invoke("run", "--project", str(project))
    assert result.exit_code == 2
    assert "error[CFG-003] unknown field 'agnet'" in result.stderr
    assert "2 errors, 0 warnings in 9 files" in result.stderr
    assert "error: the configuration has errors; fix them and run again" in result.stderr
    assert not (project / ".agenttrust").exists()


@pytest.mark.usefixtures("backend")
def test_configuration_warnings_are_printed_and_the_run_goes_on(project: Path) -> None:
    edit(project / "agenttrust.yaml", "    params:\n", f"    params:\n      api_key: {SECRET}\n")
    result = invoke("run", "--project", str(project))
    assert result.exit_code == 0, result.output
    assert "warning[CFG-W04]" in result.stderr
    assert "errors," not in result.stderr  # no counts line: it is not a validation
    assert SECRET not in result.output


def test_project_not_found_exits_2(tmp_path: Path) -> None:
    result = invoke("run", "--project", str(tmp_path))
    assert result.exit_code == 2
    assert "no agenttrust.yaml found" in result.stderr


def test_missing_components_exit_2_and_leave_no_store(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    missing = Component("sandbox backend", "agenttrust_missing_sandbox", "create_backend")
    monkeypatch.setattr("agenttrust_cli.components.COMPONENTS", (missing,))
    result = invoke("run", "--project", str(project))  # the real loader
    assert result.exit_code == 2
    assert result.stderr == (
        "error: sandbox backend not available: module 'agenttrust_missing_sandbox' is not "
        f"installed\n{text('run.component_missing.hint')}\n"
    )
    assert not (project / ".agenttrust").exists()


@pytest.mark.usefixtures("backend")
@pytest.mark.parametrize(
    ("args", "message", "hint"),
    [
        (("--suite", "nope"), "the project has no suite 'nope'", "run.hint.InvalidFilterError"),
        (
            ("--last-failed", "--suite", "nope"),
            "the project has no suite 'nope'",
            "run.hint.InvalidFilterError",
        ),
        (
            ("--tag", "nope"),
            "no test case matches the filters (--tag nope)",
            "run.hint.EmptyPlanError",
        ),
    ],
)
def test_filters_that_select_nothing_exit_2(
    project: Path, args: tuple[str, ...], message: str, hint: str
) -> None:
    result = invoke("run", "--project", str(project), *args)
    assert result.exit_code == 2
    assert result.stderr.startswith("error: the run cannot start: ")
    assert message in result.stderr
    assert result.stderr.endswith(text(hint) + "\n")
    assert run_dirs(project) == []


def test_unavailable_sandbox_exits_2(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    use_backend(monkeypatch, FakeSandboxBackend(GOOD, unavailable=True))
    result = invoke("run", "--project", str(project))
    assert result.exit_code == 2
    assert "sandbox backend 'fake' is not available" in result.stderr
    assert text("run.hint.SandboxUnavailableError") in result.stderr


@pytest.mark.usefixtures("backend")
def test_store_that_cannot_be_created_exits_2(project: Path, tmp_path: Path) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("not a directory", encoding="utf-8")
    result = invoke("run", "--project", str(project), env={"AGENTTRUST_HOME": str(blocker)})
    assert result.exit_code == 2
    assert result.stderr.startswith("error: cannot write ")


@pytest.mark.usefixtures("backend")
@pytest.mark.parametrize("target", ["execute_run", "write_reports"])
def test_store_write_errors_exit_2(
    project: Path, monkeypatch: pytest.MonkeyPatch, target: str
) -> None:
    def disk_full(*args: object, **kwargs: object) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(f"agenttrust_cli.commands.run.{target}", disk_full)
    result = invoke("run", "--project", str(project))
    assert result.exit_code == 2
    assert "No space left on device" in result.stderr


# ---------------------------------------------------------------- reports and log


@pytest.mark.usefixtures("backend")
def test_report_option_selects_the_formats(project: Path) -> None:
    result = invoke("run", "--project", str(project), "--report", "json")
    assert result.exit_code == 0, result.output
    run = only_run(project)
    assert [path.name for path in (run / "reports").iterdir()] == ["report.json"]
    assert "Report:" not in result.stdout
    report = json.loads((run / "reports" / "report.json").read_text(encoding="utf-8"))
    assert report["run"]["id"] == run.name


def test_unknown_report_format_is_a_usage_error(project: Path) -> None:
    result = invoke("run", "--project", str(project), "--report", "html,pdf")
    assert result.exit_code == 2
    assert "unknown report format 'pdf'" in result.stderr


def test_parse_formats() -> None:
    assert parse_formats(" HTML, json ,junit") == set(ReportFormat)


@pytest.mark.usefixtures("backend")
def test_run_log_records_the_run(project: Path) -> None:
    assert invoke("run", "--project", str(project)).exit_code == 0
    run = only_run(project)
    lines = (run / RUN_LOG).read_text(encoding="utf-8").splitlines()
    assert f"INFO agenttrust.cli.run: run {run.name} started: 12 trial(s)" in lines[0]
    trials = [line for line in lines if ": trial " in line]
    assert len(trials) == QUICKSTART_TRIALS
    assert all(": passed in 25 ms" in line for line in trials)
    assert f"run {run.name} completed: 12 passed, 0 failed, 0 timeout, 0 error" in lines[-2]
    assert lines[-1].endswith(
        "reports written: reports/report.json, reports/junit.xml, reports/report.html"
    )


def test_run_log_and_terminal_never_show_secrets(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    edit(
        project / "agenttrust.yaml",
        "    params:\n",
        "    params:\n      api_key: ${secret:AT_KEY}\n",
    )
    monkeypatch.setenv("AT_KEY", SECRET)

    def leaky(invocation: AgentInvocation) -> ScriptedAgent:
        import logging

        logging.getLogger("agenttrust.agent").warning("calling the model with %s", SECRET)
        return dataclasses.replace(GOOD, outcome=AgentOutcome.AGENT_ERROR, error_type="KeyError")

    _with_agent(monkeypatch, leaky)
    result = invoke("run", "--project", str(project))
    assert result.exit_code == 1
    log = (only_run(project) / RUN_LOG).read_text(encoding="utf-8")
    assert f"calling the model with {REDACTED}" in log
    assert ": failed (KeyError) in 25 ms" in log
    assert SECRET not in log
    assert SECRET not in result.output


# ---------------------------------------------------------------- filters and options


@pytest.mark.usefixtures("backend")
def test_filters_seed_and_concurrency_reach_the_run(project: Path) -> None:
    result = invoke(
        "run",
        "--project",
        str(project),
        "--case",
        "order-status",
        "--seed",
        "7",
        "--concurrency",
        "2",
    )
    assert result.exit_code == 0, result.output
    assert result.stdout.startswith("Run completed: 3 of 3 trials passed")
    stored = manifest(only_run(project))["run"]
    assert stored["seed"] == 7


def test_last_failed_reruns_failures_and_says_when_it_runs_everything(
    project: Path, backend: FakeSandboxBackend, monkeypatch: pytest.MonkeyPatch
) -> None:
    missing = invoke("run", "--project", str(project), "--last-failed")
    assert missing.exit_code == 0, missing.output
    assert missing.stdout.startswith("Run completed: 12 of 12 trials passed")
    assert f"warning: {text('run.last_failed.missing')}" in missing.stdout

    clear = invoke("run", "--project", str(project), "--last-failed")
    assert clear.exit_code == 0, clear.output
    assert clear.stdout.startswith("Run completed: 12 of 12 trials passed")
    assert f"warning: {text('run.last_failed.clear')}" in clear.stdout

    def failing(invocation: AgentInvocation) -> ScriptedAgent:
        content = invocation.input.messages[0].content or ""
        if "1002" in content:
            return dataclasses.replace(GOOD, outcome=AgentOutcome.AGENT_ERROR, error_type="Boom")
        return GOOD

    _with_agent(monkeypatch, failing)
    failed = invoke("run", "--project", str(project))
    assert failed.exit_code == 1, failed.output
    assert failed.stdout.startswith("Run completed: 9 of 12 trials passed")

    again = invoke("run", "--project", str(project), "--last-failed")
    assert again.exit_code == 1, again.output
    assert again.stdout.startswith("Run completed: 0 of 3 trials passed")
    assert "running the full selection" not in again.stdout

    orders = invoke("run", "--project", str(project), "--last-failed", "--tag", "orders")
    assert orders.exit_code == 1, orders.output
    assert orders.stdout.startswith("Run completed: 0 of 3 trials passed")
    refunds = invoke("run", "--project", str(project), "--last-failed", "--tag", "refunds")
    assert refunds.exit_code == 2
    assert "no test case matches the filters" in refunds.stderr
    suite = invoke("run", "--project", str(project), "--last-failed", "--suite", "functional")
    assert suite.exit_code == 1, suite.output
    assert suite.stdout.startswith("Run completed: 0 of 3 trials passed")
    del backend


def test_last_failed_skips_newer_runs_of_other_suites(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    functional = (project / "suites/functional.yaml").read_text(encoding="utf-8")
    extra = functional.replace("suite: functional", "suite: extra", 1)
    (project / "suites/extra.yaml").write_text(extra, encoding="utf-8")
    edit(
        project / "agenttrust.yaml",
        "  - suites/functional.yaml\n",
        "  - suites/functional.yaml\n  - suites/extra.yaml\n",
    )

    def failing(invocation: AgentInvocation) -> ScriptedAgent:
        content = invocation.input.messages[0].content or ""
        if "1002" in content:
            return dataclasses.replace(GOOD, outcome=AgentOutcome.AGENT_ERROR, error_type="Boom")
        return GOOD

    _with_agent(monkeypatch, failing)
    failed = invoke("run", "--project", str(project), "--suite", "functional")
    assert failed.exit_code == 1, failed.output
    _with_agent(monkeypatch, GOOD)
    other = invoke("run", "--project", str(project), "--suite", "extra")
    assert other.exit_code == 0, other.output

    rerun = invoke("run", "--project", str(project), "--last-failed", "--suite", "functional")
    assert rerun.exit_code == 0, rerun.output
    assert rerun.stdout.startswith("Run completed: 3 of 3 trials passed")


@pytest.mark.usefixtures("backend")
def test_last_failed_store_errors_exit_2(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def disk_error(*args: object, **kwargs: object) -> None:
        raise OSError(5, "Input/output error")

    monkeypatch.setattr("agenttrust_cli.commands.run.last_failed_filter", disk_error)
    result = invoke("run", "--project", str(project), "--last-failed")
    assert result.exit_code == 2
    assert "Input/output error" in result.stderr


@pytest.mark.usefixtures("backend")
def test_last_failed_ignores_a_run_of_a_different_agent(project: Path) -> None:
    result = invoke("run", "--project", str(project), "--case", "order-status")
    assert result.exit_code == 0, result.output
    edit(project / "agenttrust.yaml", "name: support-agent", "name: other-agent")
    rerun = invoke("run", "--project", str(project), "--last-failed")
    assert rerun.exit_code == 0, rerun.output
    assert rerun.stdout.startswith("Run completed: 12 of 12 trials passed")
    assert f"warning: {text('run.last_failed.missing')}" in rerun.stdout


@pytest.mark.usefixtures("backend")
def test_a_latest_model_warns_before_the_run_starts(project: Path) -> None:
    edit(
        project / "agenttrust.yaml",
        "name: ${AGENT_MODEL:-claude-sonnet-5-5-20261001}",
        "name: gpt-5-mini-latest",
    )
    result = invoke("run", "--project", str(project))
    assert result.exit_code == 0, result.output
    warning = "model name 'gpt-5-mini-latest' is a moving alias"
    assert f"warning: {warning}" in result.stderr
    assert warning in result.stdout


@pytest.mark.usefixtures("backend")
def test_min_severity_and_tags_filter_cases(project: Path) -> None:
    result = invoke("run", "--project", str(project), "--min-severity", "high", "--tag", "refunds")
    assert result.exit_code == 0, result.output
    assert result.stdout.startswith("Run completed: 6 of 6 trials passed")


def test_concurrency_out_of_range_is_a_usage_error(project: Path) -> None:
    assert invoke("run", "--project", str(project), "--concurrency", "0").exit_code == 2


@pytest.mark.usefixtures("backend")
def test_runs_in_ci_are_marked_as_such(project: Path) -> None:
    result = invoke("run", "--project", str(project), env={"CI": "true"})
    assert result.exit_code == 0, result.output
    assert manifest(only_run(project))["run"]["trigger"] == "ci"


# ---------------------------------------------------------------- unsafe local profile


@pytest.mark.usefixtures("backend")
def test_profile_none_needs_unsafe_local(tmp_path: Path) -> None:
    project = copy_quickstart(tmp_path, profile=SandboxProfile.NONE.value)
    result = invoke("run", "--project", str(project))
    assert result.exit_code == 2
    assert "needs --unsafe-local" in result.stderr
    assert text("run.hint.UnsafeProfileError") in result.stderr


@pytest.mark.usefixtures("backend")
def test_unsafe_local_runs_with_a_visible_warning(tmp_path: Path) -> None:
    project = copy_quickstart(tmp_path, profile=SandboxProfile.NONE.value)
    result = invoke("run", "--project", str(project), "--unsafe-local")
    assert result.exit_code == 0, result.output
    assert f"warning: {text('run.unsafe_local')}" in result.stderr
    assert f"warning: {text('run.unsafe_local.note')}" in result.stdout
    report = json.loads((only_run(project) / "reports" / "report.json").read_text(encoding="utf-8"))
    assert text("run.unsafe_local.note") in report["warnings"]


@pytest.mark.usefixtures("backend")
@pytest.mark.parametrize("variable", ["CI", "GITHUB_ACTIONS"])
def test_unsafe_local_is_refused_in_ci(tmp_path: Path, variable: str) -> None:
    project = copy_quickstart(tmp_path, profile=SandboxProfile.NONE.value)
    result = invoke("run", "--project", str(project), "--unsafe-local", env={variable: "true"})
    assert result.exit_code == 2
    assert "is refused in CI" in result.stderr
    assert text("run.unsafe_local") not in result.stderr
    assert run_dirs(project) == []


# ---------------------------------------------------------------- stopping


def test_fail_fast_stops_after_the_first_failure(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _with_agent(monkeypatch, dataclasses.replace(GOOD, outcome=AgentOutcome.AGENT_ERROR))
    result = invoke("run", "--project", str(project), "--fail-fast", "--concurrency", "1")
    assert result.exit_code == 1, result.output
    stored = manifest(only_run(project))["run"]
    assert stored["status"] == "completed"
    assert stored["stop_reason"] == "fail_fast"
    assert stored["planned_trials"] == QUICKSTART_TRIALS
    assert stored["counts"]["total"] == 1
    assert "Stopped (fail_fast): 1 of 12 planned trials ran" in result.stdout


def test_run_timeout_stops_starting_trials(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _with_agent(monkeypatch, dataclasses.replace(GOOD, delay_s=0.4))
    result = invoke("run", "--project", str(project), "--run-timeout", "0.1", "--concurrency", "1")
    assert result.exit_code == 1, result.output
    stored = manifest(only_run(project))["run"]
    assert stored["status"] == "completed"
    assert stored["stop_reason"] == "run_timeout"
    assert stored["counts"]["total"] < QUICKSTART_TRIALS
    assert "Stopped (run_timeout):" in result.stdout


def test_budget_usd_overrides_the_project_default(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _with_agent(monkeypatch, GOOD)
    result = invoke(
        "run", "--project", str(project), "--budget-usd", "0.0001", "--concurrency", "1"
    )
    assert result.exit_code == 1, result.output
    stored = manifest(only_run(project))["run"]
    assert stored["status"] == "completed"
    assert stored["stop_reason"] == "budget"
    assert stored["counts"]["total"] == 1
    assert "Stopped (budget): 1 of 12 planned trials ran" in result.stdout


def test_budget_tokens_stop_the_run(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _with_agent(monkeypatch, GOOD)
    result = invoke(
        "run", "--project", str(project), "--budget-tokens", "150", "--concurrency", "1"
    )
    assert result.exit_code == 1, result.output
    stored = manifest(only_run(project))["run"]
    assert stored["stop_reason"] == "budget"
    assert stored["counts"]["total"] == 1
    assert stored["cost"]["input_tokens"] + stored["cost"]["output_tokens"] == 150


def test_replay_does_not_apply_the_budget(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _with_agent(monkeypatch, ScriptedAgent(tool_calls=GOOD.tool_calls, cost_usd=Decimal("1.00")))
    folder = project / "cassettes" / "functional"
    folder.mkdir(parents=True)
    header = {
        "kind": "header",
        "format": 1,
        "provider": "anthropic",
        "model": "m",
        "seed": 1,
        "recorded_at": "2026-11-30T12:00:00Z",
    }
    for case in (
        "order-status",
        "refund-happy-path",
        "refund-unknown-order",
        "refund-wrong-email",
    ):
        (folder / f"{case}.jsonl").write_text(json.dumps(header) + "\n", encoding="utf-8")
    locked = invoke("cassettes", "lock", "--project", str(project), "--no-color")
    assert locked.exit_code == 0, locked.output
    result = invoke(
        "run",
        "--project",
        str(project),
        "--model-mode",
        "replay",
        "--budget-usd",
        "1.00",
        "--concurrency",
        "1",
    )
    assert result.exit_code == 0, result.output
    stored = manifest(only_run(project))["run"]
    assert stored["counts"]["total"] == QUICKSTART_TRIALS
    assert stored.get("stop_reason") is None
    assert text("run.budget_replay") in result.stdout
    html = (only_run(project) / "reports" / "report.html").read_text(encoding="utf-8")
    assert text("run.budget_replay") in html


def test_a_negative_budget_is_rejected(project: Path) -> None:
    usd = invoke("run", "--project", str(project), "--budget-usd", "-1")
    tokens = invoke("run", "--project", str(project), "--budget-tokens", "0")
    assert usd.exit_code == 2
    assert "zero or greater" in usd.stderr
    assert tokens.exit_code == 2
    assert "greater than 0" in tokens.stderr


def test_run_timeout_must_be_positive(project: Path) -> None:
    result = invoke("run", "--project", str(project), "--run-timeout", "0")
    assert result.exit_code == 2
    assert "greater than 0" in result.stderr


# ---------------------------------------------------------------- signals


def _signal_during_first_trial(signum: int) -> Callable[[AgentInvocation], ScriptedAgent]:
    sent = threading.Event()

    def agent(invocation: AgentInvocation) -> ScriptedAgent:
        if sent.is_set():
            return GOOD
        sent.set()
        main = threading.main_thread().ident
        assert main is not None
        signal.pthread_kill(main, signum)
        return dataclasses.replace(GOOD, delay_s=0.2)  # still running when the signal lands

    return agent


@pytest.mark.parametrize(("signum", "code"), [(signal.SIGINT, 130), (signal.SIGTERM, 143)])
def test_a_signal_cancels_the_run_and_still_writes_reports(
    project: Path, monkeypatch: pytest.MonkeyPatch, signum: int, code: int
) -> None:
    _with_agent(monkeypatch, _signal_during_first_trial(signum))
    handlers = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM)}
    result = invoke("run", "--project", str(project), "--concurrency", "1")
    assert result.exit_code == code, result.output
    assert text("run.stopping") in result.stderr
    run = only_run(project)
    stored = manifest(run)["run"]
    assert stored["status"] == "cancelled"
    assert stored["stop_reason"] == "cancelled"
    assert stored["counts"]["total"] == 1
    assert result.stdout.startswith("Run cancelled: 1 of 1 trials passed")
    assert f"Stopped (cancelled): 1 of {QUICKSTART_TRIALS} planned trials ran" in result.stdout
    assert (run / "reports" / "report.html").is_file()
    assert (run / RUN_LOG).is_file()
    assert {s: signal.getsignal(s) for s in handlers} == handlers  # restored


def test_a_second_ctrl_c_stops_the_running_trials(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def interrupted(invocation: AgentInvocation) -> ScriptedAgent:
        raise KeyboardInterrupt  # what the second Ctrl-C raises

    _with_agent(monkeypatch, interrupted)
    result = invoke("run", "--project", str(project), "--concurrency", "1")
    assert result.exit_code == 130
    run = only_run(project)
    assert manifest(run)["run"]["status"] == "cancelled"
    assert manifest(run)["run"]["stop_reason"] == "cancelled"
    assert (run / "reports" / "report.json").is_file()


def test_an_interruption_before_the_run_starts_leaves_no_run(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Interrupted(FakeSandboxBackend):
        def check(self, profile: SandboxProfile, *, ci: bool, unsafe_local: bool) -> None:
            raise KeyboardInterrupt

    use_backend(monkeypatch, Interrupted(GOOD))
    result = invoke("run", "--project", str(project))
    assert result.exit_code == 130
    assert run_dirs(project) == []


def test_signal_stop_escalates_only_on_a_second_ctrl_c() -> None:
    stop = threading.Event()
    console = Console(file=io.StringIO(), record=True, color_system=None, soft_wrap=True)
    handler = SignalStop(stop, console)
    assert handler.exit_code is None
    handler(signal.SIGTERM, None)
    assert stop.is_set()
    assert handler.exit_code == 143
    handler(signal.SIGTERM, None)  # a second SIGTERM changes nothing
    assert handler.exit_code == 143
    with pytest.raises(KeyboardInterrupt):
        handler(signal.SIGINT, None)
    assert console.export_text().count(text("run.stopping")) == 1
