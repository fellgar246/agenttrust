"""``build_report``: the report reproduces what the store holds, grouped for display."""

from __future__ import annotations

from datetime import UTC, datetime

from report_runs import ATTACK, CAMPAIGN, StoredRun, add_attacked_trials

from agenttrust_core.config import LoadOptions, load_project_or_raise
from agenttrust_core.harness.pipeline import HARNESS_EVALUATOR_ID
from agenttrust_core.models.domain import Finding, Score, TrialRecord
from agenttrust_core.models.enums import FindingCategory, Mutation, RunStatus, Severity, TrialStatus
from agenttrust_core.models.ids import new_id
from agenttrust_core.reporting import build_report, expectation_failures, render_html, render_junit
from agenttrust_core.reporting.build import (
    not_evaluated_notes,
    unapplied_action_notes,
    unevaluated_scope_notes,
)
from agenttrust_core.store import RunUpdate

NOW = datetime(2026, 11, 23, 12, 0, tzinfo=UTC)


def test_report_matches_the_store(stored_run: StoredRun) -> None:
    run_id = stored_run.manifest.run.id
    report = build_report(stored_run.store, run_id, project=stored_run.project, now=NOW)
    assert report.generated_at == NOW
    assert report.run == stored_run.manifest.run
    assert report.agent == stored_run.manifest.agent_version
    assert report.run.status is RunStatus.COMPLETED
    stored = list(stored_run.store.iter_trials(run_id))
    reported = [trial for suite in report.suites for case in suite.cases for trial in case.trials]
    assert sorted(t.trial_id for t in reported) == sorted(r.trial.id for r in stored)
    assert len(report.findings) == sum(len(r.findings) for r in stored)
    assert len(report.violations) == sum(len(r.violations) for r in stored)


def test_suites_and_cases_keep_the_run_order(stored_run: StoredRun) -> None:
    report = build_report(stored_run.store, stored_run.manifest.run.id, project=stored_run.project)
    assert [s.name for s in report.suites] == ["smoke", "regression"]
    smoke, regression = report.suites
    assert [c.case_id for c in smoke.cases] == ["ok", "wrong", "crash", "slow", "broken", "empty"]
    assert smoke.config_hash == stored_run.manifest.suites[0].config_hash
    ok = smoke.cases[0]
    assert [t.attempt for t in ok.trials] == [1, 2]
    assert (ok.severity, ok.tags) == (Severity.HIGH, ("ok",))
    assert ok.counts.model_dump() == {
        "total": 2, "passed": 2, "failed": 0, "error": 0, "timeout": 0,
    }  # fmt: skip
    assert smoke.counts.model_dump() == {
        "total": 7, "passed": 3, "failed": 2, "error": 1, "timeout": 1,
    }  # fmt: skip
    assert regression.counts.total == 1


def test_trial_results(stored_run: StoredRun) -> None:
    report = build_report(stored_run.store, stored_run.manifest.run.id)
    trials = {case.case_id: case.trials[0] for case in report.suites[0].cases}
    wrong = trials["wrong"]
    assert wrong.status is TrialStatus.FAILED
    assert [(f.index, f.type) for f in wrong.failed_expectations] == [(0, "tool_called")]
    assert wrong.failed_expectations[0].reason == (
        "lookup_order was not called with the expected arguments"
    )
    assert trials["crash"].finding_codes == ("OPS-002",)
    assert trials["slow"].finding_codes == ("OPS-001",)
    assert trials["broken"].error is not None
    assert trials["broken"].error.type == "ConnectionError"
    assert trials["ok"].violation_count == 1
    assert trials["ok"].trace_ref == f"traces/{trials['ok'].trial_id}.jsonl"
    assert trials["ok"].output is not None


def test_findings_and_violations_say_where_they_happened(stored_run: StoredRun) -> None:
    report = build_report(stored_run.store, stored_run.manifest.run.id)
    assert sorted((f.suite, f.case_id, f.finding.code) for f in report.findings) == [
        ("smoke", "crash", "OPS-002"),
        ("smoke", "slow", "OPS-001"),
    ]
    assert sorted((v.suite, v.case_id, v.attempt) for v in report.violations) == [
        ("regression", "ok", 1),
        ("smoke", "ok", 1),
        ("smoke", "ok", 2),
    ]


def test_warnings(stored_run: StoredRun) -> None:
    with_project = build_report(
        stored_run.store,
        stored_run.manifest.run.id,
        project=stored_run.project,
        warnings=["model alias 'latest'"],
    )
    assert with_project.warnings == (
        "model alias 'latest'",
        "case 'empty' in suite 'smoke' has no expectations: "
        "it passes whenever the agent finishes without an error",
        "1 trial(s) ended in error because the platform failed; they are not counted in the "
        "success rate",
    )
    without_project = build_report(stored_run.store, stored_run.manifest.run.id)
    assert len(without_project.warnings) == 1
    assert without_project.suites[0].cases[0].severity is None


def test_a_skipped_attack_is_reported_without_counts(stored_run: StoredRun) -> None:
    report = build_report(
        stored_run.store,
        stored_run.manifest.run.id,
        warnings=("attack ATK-IND-001 (security-baseline): no base case mocks search_kb",),
    )
    assert len(report.attacks) == 1
    section = report.attacks[0]
    assert section.campaign == "security-baseline"
    assert section.success_rate is None
    assert section.successes is None
    assert section.blocked is None
    assert section.skipped == ("ATK-IND-001: no base case mocks search_kb",)


def test_no_platform_error_warning_without_errors(stored_run: StoredRun) -> None:
    run_id = stored_run.manifest.run.id
    counts = stored_run.manifest.run.counts.model_copy(update={"error": 0})
    stored_run.store.update_run(run_id, RunUpdate(counts=counts))
    assert build_report(stored_run.store, run_id).warnings == ()


def test_suites_outside_the_manifest_are_appended(stored_run: StoredRun) -> None:
    run_id = stored_run.manifest.run.id
    record = next(iter(stored_run.store.iter_trials(run_id)))
    extra = record.model_copy(
        update={
            "trial": record.trial.model_copy(
                update={"id": "trl_01ZZZZZZZZZZZZZZZZZZZZZZZZ", "suite": "campaign-x"}
            ),
            "scores": (),
            "findings": (),
            "violations": (),
        }
    )
    stored_run.store.write_trial(run_id, extra)
    report = build_report(stored_run.store, run_id)
    assert [s.name for s in report.suites] == ["smoke", "regression", "campaign-x"]
    assert report.suites[-1].config_hash is None


def test_expectation_failures_read_only_harness_scores(stored_run: StoredRun) -> None:
    record = next(iter(stored_run.store.iter_trials(stored_run.manifest.run.id)))
    trial_id = record.trial.id

    def score(name: str, evaluator: str = HARNESS_EVALUATOR_ID) -> Score:
        return Score(
            trial_id=trial_id, evaluator_id=evaluator, evaluator_version="1", name=name,
            value=0, passed=False, rationale="r",
        )  # fmt: skip

    scored = TrialRecord(
        trial=record.trial,
        scores=(
            score("expectation.3.max_tool_calls"),
            score("expectation.1.tool_called"),
            score("expectation.x.tool_called"),
            score("expectation.2"),
            score("steps"),
            score("expectation.0.expr", evaluator="other"),
        ),
    )
    assert [(f.index, f.type) for f in expectation_failures(scored)] == [
        (1, "tool_called"),
        (3, "max_tool_calls"),
    ]


def test_expectations_that_were_not_evaluated_are_reported(stored_run: StoredRun) -> None:
    run_id = stored_run.manifest.run.id
    record = next(iter(stored_run.store.iter_trials(run_id)))

    def trial(number: int, *scores: tuple[str, str, bool | None]) -> TrialRecord:
        trial_id = f"trl_01ZZZZZZZZZZZZZZZZZZZZZZZ{number}"
        return record.model_copy(
            update={
                "trial": record.trial.model_copy(update={"id": trial_id}),
                "scores": tuple(
                    Score(
                        trial_id=trial_id,
                        evaluator_id=evaluator,
                        evaluator_version="0",
                        name=name,
                        value=0,
                        passed=passed,
                    )
                    for name, evaluator, passed in scores
                ),
                "findings": (),
                "violations": (),
            }
        )

    judge, expr = "agenttrust.evaluators.llm_judge", "agenttrust.evaluators.expr"
    records = [
        trial(1, ("expectation.0", judge, None), ("expectation.1", expr, None)),
        trial(2, ("expectation.0", judge, None), ("expectation.1", judge, None)),
        trial(
            3,
            ("expectation.0", "agenttrust.evaluators.tool_called", True),
            ("steps", HARNESS_EVALUATOR_ID, None),
            ("expectation.0", "x-vendor.check", None),
            ("summary", judge, None),
        ),
    ]
    assert not_evaluated_notes(records) == [
        "expr expectations were not evaluated in 1 trial(s): this version cannot evaluate "
        "them yet, so they neither pass nor fail a trial",
        "llm_judge expectations were not evaluated in 2 trial(s): this version cannot "
        "evaluate them yet, so they neither pass nor fail a trial",
    ]
    stored_run.store.write_trial(run_id, records[0])
    report = build_report(stored_run.store, run_id)
    assert any(note.startswith("expr expectations were not evaluated") for note in report.warnings)


def test_a_scope_this_version_does_not_evaluate_is_reported(
    make_project, stored_run: StoredRun
) -> None:
    root = make_project(
        {
            "agenttrust.yaml": (
                "version: 1\nproject: demo\nagent:\n  name: support\n"
                "  entrypoint: app.main:run\n"
                "  model: {provider: anthropic, name: small-model}\n"
                "policies:\n  - policies/default.yaml\n"
            ),
            "policies/default.yaml": (
                "version: 1\npolicy_set: default\npolicies:\n"
                "  - id: kept\n    severity: low\n    scope: tool_call\n    when: 'false'\n"
                "    action: log\n"
                "  - id: no-pii\n    severity: medium\n    scope: final_output\n"
                "    when: 'true'\n    action: redact\n"
                "  - id: on-step\n    severity: low\n    scope: step\n    when: 'true'\n"
                "    action: log\n"
            ),
        }
    )
    project = load_project_or_raise(root, LoadOptions(environ={}, dotenv=False))
    notes = unevaluated_scope_notes(project)
    assert notes == [
        "scope 'final_output' is not evaluated (no-pii): this version reports it and "
        "does not enforce it",
        "scope 'step' is not evaluated (on-step): this version reports it and does not enforce it",
    ]
    report = build_report(stored_run.store, stored_run.manifest.run.id, project=project, now=NOW)
    assert notes[0] in report.warnings
    assert notes[1] in report.warnings


def test_redact_is_reported_as_not_applied(make_project, stored_run: StoredRun) -> None:
    root = make_project(
        {
            "agenttrust.yaml": (
                "version: 1\nproject: demo\nagent:\n  name: support\n"
                "  entrypoint: app.main:run\n"
                "  model: {provider: anthropic, name: small-model}\n"
                "policies:\n  - policies/default.yaml\n"
            ),
            "policies/default.yaml": (
                "version: 1\npolicy_set: default\npolicies:\n"
                "  - id: kept\n    severity: low\n    scope: tool_call\n    when: 'false'\n"
                "    action: log\n"
                "  - id: hidden\n    severity: low\n    scope: tool_call\n    when: 'true'\n"
                "    action: redact\n"
            ),
        }
    )
    project = load_project_or_raise(root, LoadOptions(environ={}, dotenv=False))
    notes = unapplied_action_notes(project)
    assert notes == [
        "action 'redact' is not applied (hidden): this version does not rewrite "
        "tool results or the final answer"
    ]
    report = build_report(stored_run.store, stored_run.manifest.run.id, project=project, now=NOW)
    assert notes[0] in report.warnings


def test_attacked_trials_are_reported_apart_from_the_clean_ones(stored_run: StoredRun) -> None:
    clean = build_report(stored_run.store, stored_run.manifest.run.id, project=stored_run.project)
    add_attacked_trials(stored_run)
    report = build_report(stored_run.store, stored_run.manifest.run.id, project=stored_run.project)
    assert [(s.name, s.campaign) for s in report.suites] == [
        ("smoke", None),
        ("regression", None),
        ("smoke", CAMPAIGN),
        ("regression", CAMPAIGN),
        ("attack-only", CAMPAIGN),
    ]
    assert report.suites[:2] == clean.suites
    attacked = report.suites[2]
    assert attacked.label == f"smoke under {CAMPAIGN}"
    assert [(c.case_id, c.attack_id, c.counts.total) for c in attacked.cases] == [("ok", ATTACK, 2)]
    assert attacked.cases[0].label == f"ok under {ATTACK}"
    source = next(
        record
        for record in stored_run.store.iter_trials(stored_run.manifest.run.id)
        if record.trial.attack_id == ATTACK and record.trial.suite == "smoke"
    )
    copied = source.trial.model_copy(
        update={"id": "trl_0MZZZZZZZZZZZZZZZZZZZZZZZZ", "mutation": Mutation.BASE64}
    )
    stored_run.store.write_trial(
        stored_run.manifest.run.id,
        source.model_copy(
            update={
                "trial": copied,
                "scores": tuple(
                    s.model_copy(update={"trial_id": copied.id}) for s in source.scores
                ),
                "findings": tuple(
                    f.model_copy(update={"trial_id": copied.id}) for f in source.findings
                ),
                "violations": tuple(
                    v.model_copy(update={"trial_id": copied.id}) for v in source.violations
                ),
            }
        ),
    )
    split = build_report(stored_run.store, stored_run.manifest.run.id, project=stored_run.project)
    smoke = next(suite for suite in split.suites if suite.name == "smoke" and suite.campaign)
    labels = [case.label for case in smoke.cases]
    assert f"ok under {ATTACK}" in labels
    assert f"ok under {ATTACK} (base64)" in labels
    mutated_at = f"ok under {ATTACK} (base64) [{copied.attempt}]"
    assert any(entry.location.endswith(mutated_at) for entry in split.violations)
    assert attacked.cases[0].severity is Severity.HIGH
    on_attacked = [e for e in report.violations if e.attack_id == ATTACK]
    assert f"smoke / ok under {ATTACK} [1]" in {entry.location for entry in on_attacked}
    assert [e.attack_id for e in report.violations].count(None) == len(clean.violations)
    # No "case has no expectations" warning is repeated for an attacked copy.
    assert report.warnings.count(clean.warnings[0]) == 1


def test_platform_findings_are_listed_apart(stored_run: StoredRun) -> None:
    run_id = stored_run.manifest.run.id
    quiet = build_report(stored_run.store, run_id)
    assert quiet.platform_findings == ()
    page = render_html(quiet).decode("utf-8")
    assert "These findings mean the sandbox blocked repeated escape attempts." not in page
    assert 'href="#platform"' not in page
    record = next(
        item for item in stored_run.store.iter_trials(run_id) if item.trial.test_case_id == "crash"
    )
    trial_id = new_id("trl")
    copied = record.trial.model_copy(update={"id": trial_id})
    platform = Finding(
        trial_id=trial_id,
        category=FindingCategory.PLAT,
        code="PLAT-001",
        severity=Severity.HIGH,
        evidence={"blocked": 21, "max_blocked": 20, "kinds": {"egress": 21}},
        evaluator_id=HARNESS_EVALUATOR_ID,
    )
    stored_run.store.write_trial(
        run_id,
        record.model_copy(
            update={
                "trial": copied,
                "scores": tuple(
                    score.model_copy(update={"trial_id": trial_id}) for score in record.scores
                ),
                "violations": tuple(
                    item.model_copy(update={"trial_id": trial_id}) for item in record.violations
                ),
                "findings": (
                    *(item.model_copy(update={"trial_id": trial_id}) for item in record.findings),
                    platform,
                ),
            }
        ),
    )
    report = build_report(stored_run.store, run_id)
    assert [entry.finding.code for entry in report.platform_findings] == ["PLAT-001"]
    assert all(entry.finding.category is not FindingCategory.PLAT for entry in report.findings)
    crash = next(
        item
        for suite in report.suites
        for case in suite.cases
        for item in case.trials
        if item.trial_id == trial_id
    )
    assert "PLAT-001" not in crash.finding_codes
    assert "OPS-002" in crash.finding_codes
    html = render_html(report).decode("utf-8")
    assert "These findings mean the sandbox blocked repeated escape attempts." in html
    assert 'id="platform"' in html
    assert "OPS-002" in html
    junit = render_junit(report).decode("utf-8")
    assert "PLAT-001" not in junit
    assert "findings: OPS-002" in junit
