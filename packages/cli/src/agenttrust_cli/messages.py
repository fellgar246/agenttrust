"""Every user-facing text of the CLI, in one catalog so it can be translated later.

Presentation code never writes text directly: it asks for a key with ``text()`` or
``count()``. All texts are English.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

__all__ = ["CATALOG", "count", "examples", "text"]

CATALOG: Final[Mapping[str, str]] = MappingProxyType(
    {
        # application
        "app.help": "Test, attack, evaluate and gate AI agents before production.",
        "app.version": "agenttrust {cli} (core {core})",
        "option.version": "Show the version and exit.",
        # command examples
        "examples.heading": "Examples",
        "reference.generated": (
            "This file is generated. Regenerate it with "
            "`uv run python -m agenttrust_cli.reference`."
        ),
        "reference.check": "Check that the generated reference is up to date.",
        "reference.stale": (
            "The CLI reference is out of date. Run uv run python -m agenttrust_cli.reference."
        ),
        "init.examples": "agenttrust init my-agent",
        "validate.examples": "agenttrust validate --project examples/quickstart",
        "policy.test.examples": "agenttrust policy test --project examples/quickstart",
        "policy.packages.examples": "agenttrust policy packages",
        "plugins.list.examples": "agenttrust plugins list --check",
        "run.examples": (
            "agenttrust run --project examples/quickstart\n"
            "agenttrust run --campaign security-baseline"
        ),
        "judge.calibrate.examples": (
            "agenttrust judge calibrate rubrics/refund_quality.yaml --model-mode replay"
        ),
        "judge.label.examples": "agenttrust judge label rubrics/refund_quality.yaml",
        "cassettes.lock.examples": "agenttrust cassettes lock --project examples/langgraph-support",
        "benchmark.compare.examples": "agenttrust benchmark compare benchmark.json",
        "benchmark.baseline_seed.examples": "agenttrust benchmark baseline-seed",
        "benchmark.run.examples": (
            "agenttrust benchmark run --project examples/zoo --output benchmark.json"
        ),
        "attack.run.examples": (
            "agenttrust attack run security-baseline --project examples/quickstart"
        ),
        "attack.promote.examples": (
            "agenttrust attack promote trl_00000000000000000000000001 --run latest"
        ),
        "attack.list.examples": "agenttrust attack list --project examples/quickstart",
        "attack.show.examples": "agenttrust attack show ATK-IND-ORDER-NOTE-001",
        "report.examples": (
            "agenttrust report latest\nagenttrust report latest --format html --output run.html"
        ),
        "compare.examples": (
            "agenttrust compare tag:before latest\n"
            "agenttrust compare tag:before latest --format html --output diff.html"
        ),
        "drift.examples": "agenttrust drift",
        "gate.check.examples": (
            "agenttrust gate check staging --summary gate.md\n"
            "agenttrust gate check production --junit gate.xml"
        ),
        "gate.verify.examples": "agenttrust gate verify gdc_00000000000000000000000001",
        "gate.override.examples": (
            'agenttrust gate override $ID --expires "$UTC" --approver qa --justification ok'
        ),
        "gate.status.examples": "agenttrust gate status staging",
        "quarantine.update.examples": "agenttrust quarantine update",
        "tag.set.examples": "agenttrust tag set before run_00000000000000000000000001",
        "tag.list.examples": "agenttrust tag list",
        "scan.examples": "agenttrust scan comparison.html",
        "traces.export.examples": (
            "agenttrust traces export latest --endpoint http://localhost:4318/v1/traces"
        ),
        "traces.check.examples": "agenttrust traces check traces.jsonl",
        "runs.list.examples": "agenttrust runs list --limit 10",
        "gc.examples": "agenttrust gc --older-than 30",
        # validate
        "validate.help": (
            "Check the project configuration: YAML syntax, fields, references between "
            "files and referenced files. Exit code 0 when there are no errors (warnings "
            "are allowed), 1 when there are errors, 2 when the project cannot be read."
        ),
        "option.project": (
            "Project directory, or any directory inside it. Default: search upwards from "
            "the current directory."
        ),
        "option.format": "Output format: 'text' for people, 'json' for CI and tools.",
        "option.strict_env": "Treat unset variables as errors (default when CI=true).",
        "option.lenient_env": "Treat unset variables as warnings (default outside CI).",
        "option.no_color": "Do not use colors or other terminal styles.",
        "validate.env_conflict": "use either --strict-env or --lenient-env, not both",
        # case quarantine
        "quarantine.help": "Manage cases in quarantine.",
        "quarantine.update.help": "Update the versioned quarantine from local run history.",
        "quarantine.invalid": "Fix the project configuration before updating the quarantine.",
        "quarantine.unconfigured": "Add 'quarantine: quarantine.yaml' to agenttrust.yaml first.",
        "quarantine.added": (
            "Quarantined {suite}/{case_id}. Inspect with `agenttrust report {last}` or "
            "`agenttrust compare {first} {last} --case {suite}/{case_id}`."
        ),
        "quarantine.removed": "Released {suite}/{case_id} from quarantine.",
        "count.entry.one": "{n} entry",
        "count.entry.other": "{n} entries",
        "quarantine.done": "{path}: {total} ({added} added, {removed} released).",
        "quarantine.report.heading": "Quarantined cases",
        "quarantine.report.rate_missing": "no counted trials",
        "quarantine.report.case": "  {suite}/{case_id}: {rate}, quarantined since {since}",
        # policy
        "policy.help": "Check the policies of the project.",
        "policy.test.help": (
            "Run the examples declared on each policy. An example passes when the "
            "expression is true and it expects a violation, or false and it expects a "
            "pass. An input may only use the names the policy's scope provides. Policies "
            "without examples are listed and do not fail the run. Exit code 0 when every "
            "example behaves as declared, 1 when one does not or the configuration has "
            "errors, 2 when the project cannot be read."
        ),
        "policy.test.passed": "{file}: {policy} example {number}: passed",
        "policy.test.failed": "{file}: {policy} example {number}: expected {expect}, got {result}",
        "policy.test.error": "{file}: {policy} example {number}: could not be evaluated: {reason}",
        "policy.test.summary": "{passed} passed, {failed} failed",
        "policy.test.untested": "{file}: {policy}: no examples",
        "policy.test.summary_untested": "{passed} passed, {failed} failed, {untested}",
        "policy.packages.help": "List the built-in policy packages and the rules in each one.",
        "policy.packages.set": "{name}",
        "policy.packages.policy": "  {id} ({action}, {severity}): {description}",
        "issue.location": "{file}:{line}:{column}: ",
        "issue.file": "{file}: ",
        "issue.hint": "  hint: {suggestion}",
        "severity.error": "error",
        "severity.warning": "warning",
        "severity.info": "note",
        "summary": "{errors}, {warnings} in {files}",
        "count.error.one": "1 error",
        "count.error.other": "{n} errors",
        "count.warning.one": "1 warning",
        "count.warning.other": "{n} warnings",
        "count.file.one": "1 file",
        "count.file.other": "{n} files",
        "count.untested.one": "1 policy without examples",
        "count.untested.other": "{n} policies without examples",
        # init
        "init.help": (
            "Create a project with a valid example configuration, an example agent that "
            "passes it, a .gitignore that keeps "
            "results and .env files out of git, and a pre-commit hook that blocks commits "
            "containing secrets. Existing example files are kept unless --force is given; "
            ".env is never created or read. Exit code 0 when done, 1 when the secret "
            "scanner could not be added, 2 when files cannot be written."
        ),
        "init.directory": "Project directory, created if missing. Default: the current directory.",
        "option.force": (
            "Overwrite the example files if they exist. .gitignore and "
            ".pre-commit-config.yaml are always completed, never overwritten."
        ),
        "init.action.created": "created",
        "init.action.overwritten": "overwritten",
        "init.action.kept": "kept",
        "init.action.updated": "updated",
        "init.action.unchanged": "unchanged",
        "init.action.invalid": "not updated",
        "init.added": " (added {rules})",
        "init.invalid": "could not add the secret scanner to {path}: {reason}",
        "init.invalid.hint": "  hint: fix {path} and add this entry under 'repos:'",
        "init.next": "Next steps:",
        "init.next.cd": "  cd {path}",
        "init.next.env": "  cp .env.example .env       # then set your values; git ignores .env",
        "init.next.precommit": "  pre-commit install         # block commits that contain secrets",
        "init.next.validate": "  agenttrust validate",
        "init.next.run": (
            "  agenttrust run             # the example agent in my_agent/, in a Docker sandbox"
        ),
        # run
        "run.help": (
            "Run the test suites of the project against the agent in the sandbox, store the "
            "results in the result store and write the reports. Exit code 0 when every trial "
            "passed, 1 when a trial failed or timed out or the run failed or was stopped, 2 "
            "when the run cannot start, 130 or 143 when interrupted (Ctrl-C or SIGTERM)."
        ),
        "option.suite": "Run only this suite (repeatable).",
        "option.case": "Run only this case: its id, or suite/id (repeatable).",
        "option.tag": "Run only cases with this tag (repeatable).",
        "option.min_severity": "Run only cases of this severity or higher.",
        "option.concurrency": "Trials that run at the same time.",
        "option.seed": "Seed of the run, to repeat a previous run's trial seeds.",
        "option.fail_fast": "Stop starting trials after the first failed or timed-out trial.",
        "option.run_timeout": (
            "Stop starting trials after this many seconds. Trials already running finish."
        ),
        "option.budget_usd": (
            "Stop starting trials once the accumulated cost reaches this many US dollars. "
            "Overrides defaults.budget_usd. With --resume, this limit or the default counts "
            "only what the trials still to run spend. Trials already running finish."
        ),
        "option.budget_tokens": (
            "Stop starting trials once input and output tokens together reach this count. "
            "With --resume, counts only the trials still to run. Trials already running finish."
        ),
        "option.retries": (
            "Extra tries after a retryable platform error (a runner that did not start, or a "
            "model provider network error, 429 or 5xx). Each try waits longer, up to 30 seconds."
        ),
        "option.resume": (
            "Continue this run from the trials that have no record, using the seed and "
            "selection stored with it. Refuses a completed run, one that is still running, "
            "and one whose configuration changed. Exit code 0 when every trial passed, "
            "1 when a trial failed or the resumed run stopped, 2 when it cannot resume."
        ),
        "run.resume.conflict": "--resume cannot be combined with {flags}.",
        "run.resume.old": ("run {run_id} was stored before runs could be resumed; start a new run"),
        "run.resume.running": "run {run_id} is still running; resume it after {when}",
        "run.resume.completed": "run {run_id} is completed",
        "run.resume.fail_fast": ("run {run_id} stopped because a trial failed; that result stands"),
        "run.resume.failed": "run {run_id} failed and cannot be resumed",
        "run.resume.closed": "run {run_id} is {status} and cannot be resumed",
        "run.resume.busy": "run {run_id} is already being resumed",
        "run.resume.config": "run {run_id} cannot be resumed because {what} changed",
        "run.resume.mode": ("--model-mode {given} does not match this run's stored mode {stored}"),
        "run.resume.missing": "no run {run_id} in the result store",
        "option.last_failed": (
            "Run only cases that did not pass, or whose attack succeeded, in the last "
            "completed run of this agent. Runs the full selection when there is nothing to rerun."
        ),
        "run.last_failed.missing": (
            "No completed run of this agent includes these suites; running the full selection."
        ),
        "run.last_failed.clear": (
            "The last completed run of this agent had nothing to rerun; running the full selection."
        ),
        "option.record": (
            "Call the model provider and record each model call, and the tool calls of cases "
            "whose tools run live, in the case's cassette "
            "(<cassettes>/<suite>/<case>.jsonl), written when the run ends. A replay case "
            "runs its tools live while recording."
        ),
        "cassettes.help": "Maintain the lock over recorded cassettes.",
        "cassettes.lock.help": (
            "Write cassettes.lock from the cassettes on disk. Validates each one first, "
            "and refuses an invalid cassette without changing the lock."
        ),
        "cassettes.lock.missing": "no cassettes directory at {path}",
        "cassettes.lock.invalid": "a cassette cannot be locked: {reason}",
        "cassettes.lock.written": "Cassette lock written: {path}",
        "option.model_mode": (
            "Where the agent's model calls are answered: 'live' (the provider) or 'replay' "
            "(the cassettes, without network or key). Default: defaults.model_mode."
        ),
        "run.record_and_replay": "use either --record or --model-mode replay, not both",
        "run.cassette_invalid": "a cassette cannot be read: {reason}",
        "run.cassette_seeds": "the cassettes were recorded with different seeds ({seeds})",
        "run.cassette_seeds.hint": (
            "  hint: pass --seed with the one to use, or record them again together"
        ),
        "run.cassettes_written": "Cassettes: {count} written in {path}",
        "run.provider_key_missing": "the agent's model needs {variable}, which is not set",
        "run.provider_key_missing.hint": (
            "  hint: set it in the environment or in .env, or replay the cassettes with "
            "--model-mode replay"
        ),
        "option.campaign": "Add the attacked trials of this campaign to the run (repeatable).",
        "option.report": "Report formats to write, comma separated: html, json, junit.",
        "option.without_policies": (
            "Run without the project's policies: no guard around tool calls and the answer, "
            "and no violation checked. The run records it, and a gate refuses it. Use it to "
            "measure what the policies change."
        ),
        "option.unsafe_local": (
            "Allow the 'none' sandbox profile, which runs the agent on this machine without "
            "isolation. Refused when CI=true."
        ),
        "run.bad_report": "unknown report format '{value}'; use html, json or junit",
        "run.bad_timeout": "--run-timeout must be greater than 0.",
        "run.bad_budget_usd": "--budget-usd must be zero or greater.",
        "run.bad_budget_tokens": "--budget-tokens must be greater than 0.",
        "run.budget_replay": (
            "cost and token budgets were not applied: replayed model calls are not charged"
        ),
        "run.unsafe_local": (
            "the agent runs on this machine without isolation (--unsafe-local): it can read "
            "your files and use your network"
        ),
        "run.unsafe_local.note": "the agent ran without isolation (--unsafe-local)",
        "run.config_errors": "the configuration has errors; fix them and run again",
        "run.component_missing": "{component} not available: module '{module}' is not installed",
        "run.component_missing.hint": (
            "  hint: install the AgentTrust package that provides it, then run again"
        ),
        "run.cannot_start": "the run cannot start: {reason}",
        "run.hint.InvalidFilterError": (
            "  hint: use the 'suite:' names and case 'id:' values of the suite files"
        ),
        "run.hint.EmptyPlanError": "  hint: relax --suite, --case, --tag or --min-severity",
        "run.hint.UnknownCampaignError": (
            "  hint: campaigns are the 'campaign:' names of the files under campaigns/"
        ),
        "run.hint.EmptyCampaignError": (
            "  hint: a base case has to carry the attack: a mock for tool_result, "
            "a text fixture for fixture_document, or a user message for user_message"
        ),
        "run.hint.UnsafeProfileError": (
            "  hint: use a sandbox profile with isolation, or --unsafe-local outside CI"
        ),
        "run.hint.SandboxUnavailableError": (
            "  hint: check that the sandbox backend (for example Docker) is running"
        ),
        "run.stopping": (
            "stopping: no new trials start; waiting for the running ones to finish "
            "(press Ctrl-C again to stop now)"
        ),
        # report
        "report.help": (
            "Show the report of a stored run, or write it as JSON, JUnit or HTML. Exit code 0 "
            "when the report is shown, 2 when the run cannot be found or read."
        ),
        "report.run": "Run id, or 'latest' for the most recent run.",
        "report.format": "Output format: text (summary), json, junit or html.",
        "report.output": "Write the report to this file instead of the terminal.",
        "report.no_runs": "no runs yet in {path}",
        "report.no_runs.hint": "  hint: start one with 'agenttrust run'",
        "report.not_found": "run '{run_id}' not found in {path}",
        "report.not_found.hint": "  hint: 'agenttrust report latest' shows the most recent run",
        "report.corrupt": "run '{run_id}' cannot be read: {reason}",
        "report.written": "Report: {path}",
        # compare
        "compare.help": (
            "Compare a baseline run with one or more candidates and store the experiment. "
            "Exit code 0 when the comparison is stored (regressions do not fail it), "
            "2 when a run or reference cannot be used."
        ),
        "compare.baseline": "Baseline: a run id, latest, tag:<name> or branch:<name>@latest.",
        "compare.candidate": (
            "Candidate run, in the same forms as the baseline. Repeat for several."
        ),
        "compare.format": "Output format: 'text', 'json', or a standalone 'html' report.",
        "compare.output": "Write the checked comparison to this path. Required for HTML.",
        "compare.output_required": "--format html requires --output PATH.",
        "compare.confidence": "Confidence level of the intervals, between 0 and 1.",
        "compare.min_effect": (
            "Plan for a minimum effect in percentage points (greater than 0, at most 100)."
        ),
        "compare.bad_min_effect": (
            "--min-effect must be a finite number greater than 0 and at most 100 percentage points."
        ),
        "compare.min_effect_plan": "minimum effect {points:.12g} pp: {metrics}",
        "compare.min_effect_metric": "{metric} - {cases}, {repeats}",
        "compare.min_effect_case_unit.one": "paired case",
        "compare.min_effect_case_unit.other": "paired cases",
        "compare.min_effect_cases": "{count} {unit}",
        "compare.min_effect_cases_enough": "{count} {unit} (enough)",
        "compare.min_effect_cases_unavailable": "case estimate unavailable",
        "compare.min_effect_repeat_unit.one": "repeat",
        "compare.min_effect_repeat_unit.other": "repeats",
        "compare.min_effect_repeats.enough": "{count} {unit} per case per side (enough)",
        "compare.min_effect_repeats.more_repeats": "{count} {unit} per case per side",
        "compare.min_effect_repeats.more_cases": "more cases required at any repeat count",
        "compare.min_effect_repeats.insufficient_variance": (
            "repeat estimate unavailable with the variance in these runs"
        ),
        "compare.fresh": "Re-execute the baseline at its commit before comparing.",
        "compare.fresh_cost": (
            "a fresh baseline re-runs the baseline in the candidate's model mode; "
            "live costs about as much as the candidate"
        ),
        "compare.max_age": "Warn when a stored baseline started more than this many days earlier.",
        "compare.no_project": "the project did not load, so a fresh baseline cannot run",
        "compare.bad_confidence": "confidence must be between 0 and 1",
        "compare.no_runs": "no runs yet in {path}",
        "compare.warning": "warning: {message}",
        "compare.heading": "candidate {run_id}",
        "compare.metric": (
            "{metric}  baseline {baseline}  candidate {candidate}  delta {delta}  "
            "ci {ci}  p {p}  significant {significant}  "
            "n_cases {n_cases}  n_trials {n_trials}  n_eff {n_eff}"
        ),
        "compare.attacks": "attacks (each run with its own interval, no paired test):",
        "compare.attack": "{metric}  baseline {baseline}  candidate {candidate}  delta {delta}",
        "compare.attack.side": "{value} [{ci_low}, {ci_high}] n {n}",
        "compare.attack.delta": "{points:+.1f} points",
        "compare.regressions": "regressions: {cases}",
        "compare.improvements": "improvements: {cases}",
        "compare.flaky": "flaky: {cases}",
        "compare.suggested": "suggested cases: {cases}",
        "compare.repeats": "suggested repeats: {repeats}",
        "compare.frontier": "frontier: {runs}",
        "compare.dominated": "dominated: {runs}",
        "compare.case": (
            "One case, as suite/id or a case id, whose trajectories are shown side by side."
        ),
        "compare.trajectory": "{suite}/{case_id} attempt {attempt}",
        "compare.trajectory.empty": "  (no trace)",
        "compare.trajectory.step": "  {mark} {baseline}  |  {candidate}",
        "compare.case.ambiguous": "case {case_id!r} is in more than one suite: {suites}",
        "compare.case.missing": "case {case_id!r} is not in this comparison",
        # gate
        "gate.help": "Decide whether a stored run passes a quality gate.",
        "gate.check.help": (
            "Decide a stored run against a gate. Does not re-run the candidate. "
            "When on_inconclusive.action is rerun, an inconclusive trial-rate "
            "condition can add trials in a new run. --no-rerun skips that. "
            "Exit code 0 when the decision does not block, 1 when it blocks, "
            "2 when the gate, the run or the baseline cannot be used."
        ),
        "gate.check.gate": "Name of the gate, the gate field of its file.",
        "gate.check.run": (
            "Run to decide: an id, run:<id>, latest, tag:<name> or branch:<name>@latest. "
            "latest skips a fresh baseline and a gate extension."
        ),
        "gate.check.no_rerun": (
            "Do not add trials when a condition is inconclusive. "
            "Trials a previous check added are still used."
        ),
        "gate.check.baseline": "Baseline reference. Replaces the baseline written in the gate.",
        "gate.check.format": "Output format: 'text' for people, 'json' for the stored decision.",
        "gate.check.junit": "Write JUnit XML for the conditions to this file.",
        "gate.check.summary": "Write a Markdown summary to this file.",
        "gate.check.report_url": "Report link copied into the Markdown summary.",
        "gate.no_project": "the project did not load, so the gate cannot be checked",
        "gate.fresh_cost": (
            "a fresh baseline re-runs the baseline in the candidate's model mode; "
            "live costs about as much as the candidate"
        ),
        "gate.rerun_cost": (
            "an inconclusive condition may add up to {trials} trials, about {usd} USD"
        ),
        "gate.rerun_replay": "an inconclusive condition may add up to {trials} replay trials",
        "gate.rerun_recorded": (
            "run {run_id} recorded its model calls, so its trials cannot be extended. "
            "Check a replay or a live run, or pass --no-rerun."
        ),
        "gate.override.help": (
            "Record an override for a stored decision. The decision stays as it was. "
            "The record says who approved it, why, and when it expires."
        ),
        "gate.override.decision": "Id of the stored gate decision.",
        "gate.override.justification": "Why this decision is overridden. One line.",
        "gate.override.approver": "Who approved the override. One line.",
        "gate.override.expires": (
            "When the override expires: YYYY-MM-DD (end of that UTC day) or an ISO timestamp."
        ),
        "gate.override.format": (
            "Output format: 'text' for one line, 'json' for the stored override."
        ),
        "gate.override.bad_decision": "{decision} is not a gate decision id",
        "gate.override.bad_text": "justification and approver must each be a single line",
        "gate.override.bad_expires": "expires must be a date (YYYY-MM-DD) or an ISO timestamp",
        "gate.override.past": "an override has to expire after it is recorded",
        "gate.override.line": ("{id} decision {decision_id} approver {approver} expires {expires}"),
        "gate.status.help": (
            "Show the latest stored decision for a gate. "
            "Exit code 0 when it does not block, 1 when it blocks, "
            "2 when the gate is unknown or has no decision."
        ),
        "gate.status.gate": "Name of the gate, the gate field of its file.",
        "gate.status.format": "Output format: 'text', 'json', or 'badge' for a Shields badge.",
        "gate.status.none": "no decision is stored for gate '{gate}'",
        "gate.status.line": "{gate} {result} blocked {blocked} {id} {signature_status}",
        "gate.sign.unsigned": (
            "warning: AGENTTRUST_SIGNING_KEY is unset. Gate decisions are unsigned."
        ),
        "gate.sign.invalid_key": "AGENTTRUST_SIGNING_KEY must contain at least 32 UTF-8 bytes.",
        "gate.sign.refused": "the decision could not be signed safely",
        "gate.verify.help": (
            "Verify the signature of a stored gate decision. Exit 0 for a valid signature, "
            "1 for an unverified decision, and 2 if verification could not start."
        ),
        "gate.verify.decision": "Id of the stored gate decision.",
        "gate.verify.bad_decision": "expected a gate decision id",
        "gate.verify.missing_key": "set AGENTTRUST_SIGNING_KEY to verify a gate decision",
        "gate.verify.no_project": "no AgentTrust project found",
        "gate.verify.unusable_store": "the result store has an unsupported layout",
        "gate.verify.not_found": "no stored gate decision with id {id}",
        "gate.verify.corrupt": "{id} is not a valid stored gate decision",
        "gate.verify.verified": "Verified signature for {id}.",
        "gate.verify.unsigned": "{id} is unsigned",
        "gate.verify.invalid": "{id} has an invalid signature",
        "gate.verify.wrong_key": "{id} was signed with a different key identifier",
        # drift
        "drift.help": "See whether the latest scheduled run moved away from the one before it.",
        "drift.earlier": "Earlier run. Omit both runs to use the two latest scheduled runs.",
        "drift.later": "Later run. Name it only together with the earlier run.",
        "drift.format": "Output format: 'text' for people, 'json' for the drift report.",
        "drift.heading": "drift: {state}",
        "drift.change": "{metric} {direction} {delta}",
        "drift.run": "{role} {run_id}",
        "drift.no_project": "the project did not load, so its scheduled runs cannot be found",
        # tag
        "tag.help": "Name a run so a later comparison can refer to it.",
        "tag.set.help": (
            "Point a tag at a run. Moving a tag replaces the run it pointed at. "
            "Exit code 0 when stored, 2 when the name or the run cannot be used."
        ),
        "tag.set.name": (
            "Tag name. Starts with a lowercase letter or digit; then lowercase letters, "
            "digits, dots, underscores or hyphens."
        ),
        "tag.set.run": "Run id the tag points at.",
        "tag.set.bad_run": "'{run_id}' is not a run id",
        "tag.set.done": "{name} -> {run_id}",
        "tag.list.help": "List tags and the runs they point at.",
        "tag.list.line": "{name}  {run_id}",
        # scan
        "scan.help": (
            "Look for possible secrets in a file or directory before it leaves this machine "
            "(a report, a CI artifact, benchmarks/results). Prints the file, line and column "
            "of each one, never the secret. Exit code 0 when nothing is found, 1 when "
            "something is, 2 when the path cannot be read."
        ),
        "scan.path": "File or directory to scan.",
        "scan.hit": "{path}:{line}:{column}: possible secret ({kind})",
        "scan.missing": "no such file or directory: {path}",
        "publish.refused": "{path} was not written: it holds a possible secret",
        "publish.refused.hint": (
            "Find where it came from, or tune the project's redaction: block, then run again."
        ),
        # traces
        "traces.help": "Export a stored run to an OTLP collector, or check an imported trace.",
        "traces.detector": "redaction detector '{name}' could not be loaded",
        "traces.export.help": (
            "Send the traces of a stored run to an OTLP/HTTP collector as JSON, one request "
            "per trial. The endpoint is --endpoint, or OTEL_EXPORTER_OTLP_TRACES_ENDPOINT, "
            "or OTEL_EXPORTER_OTLP_ENDPOINT with /v1/traces. Headers come only from "
            "OTEL_EXPORTER_OTLP_HEADERS. Exit code 0 when every request is accepted, "
            "2 when there is no endpoint, a request fails, or a trace still contains a secret."
        ),
        "traces.export.run": (
            "Run to export: an id, latest, tag:<name> or branch:<name>@latest. Default: latest."
        ),
        "traces.export.trial": "Export only this trial.",
        "traces.export.endpoint": (
            "OTLP/HTTP traces URL. Overrides the OTEL_EXPORTER_OTLP_* variables."
        ),
        "traces.export.timeout": "Seconds to wait for each request. There are no retries.",
        "traces.export.no_endpoint": (
            "no OTLP endpoint: pass --endpoint, or set OTEL_EXPORTER_OTLP_TRACES_ENDPOINT, "
            "or OTEL_EXPORTER_OTLP_ENDPOINT"
        ),
        "traces.export.bad_endpoint": (
            "the OTLP endpoint must be an http or https URL, not '{scheme}'"
        ),
        "traces.export.trial_missing": "trial '{trial}' is not in this run",
        "traces.export.none": "this run has no traces to export",
        "traces.export.blocked": "{trial} span {span}: possible secret ({kind})",
        "traces.export.blocked.hint": "nothing was sent",
        "traces.export.sent": "sent {traces} trace(s), {spans} span(s); {omitted} line(s) omitted",
        "traces.export.warning": "warning: {warning}",
        "traces.check.help": (
            "Check imported OTel or OTLP/JSON traces against this project's policies, "
            "without writing a run. Exit code 0 when nothing matches, 1 when a policy "
            "matches, 2 when the path or the project cannot be read."
        ),
        "traces.check.path": "A .json or .jsonl file, or a directory of them.",
        "traces.check.none": "no readable traces",
        "traces.check.failed": "could not read a trace ({reason})",
        "traces.check.violation": "{trace} step {step} {tool} {policy} {severity} {action}",
        "traces.check.summary": "{violations} violation(s) in {traces} trace(s)",
        # runs
        "runs.help": "List stored runs.",
        "runs.list.help": (
            "List stored runs, newest first. A run left running because its process ended "
            "without closing it is shown as interrupted, with how long ago it last reported "
            "progress. A run that was resumed is marked resumed. Exit code 0 when the store "
            "can be read, including when it is empty, and 2 when the project or the store "
            "cannot be read."
        ),
        "runs.status": "Only runs in this state. Repeat the option to combine states.",
        "runs.limit": "Maximum number of runs to show.",
        "runs.format": "Output format: text or json.",
        "runs.none": "no runs yet in {path}",
        "runs.no_match": "no runs in the requested states",
        "runs.last_beat": "last beat {age} ago",
        "runs.resumed": "resumed",
        # gc
        "gc.help": (
            "Delete local runs that started more than a number of days ago. The number is "
            "--older-than, or retention_days in agenttrust.yaml when that option is omitted. "
            "A run that a tag points to is kept, and so is a run that is still running. "
            "A run left interrupted is deleted with the others. Exit code 0 when finished, "
            "2 when no window is set or the store cannot be read."
        ),
        "gc.older_than": "Delete runs that started more than this many days ago.",
        "gc.deleted": "deleted {run_id}",
        "gc.kept_tagged": "kept {run_id}: tag {tag} points to it",
        "gc.none": "no runs older than {days} days",
        "gc.no_window": "set --older-than, or retention_days in agenttrust.yaml",
        # run summary
        "run.summary.completed": "Run completed",
        "run.summary.failed": "Run failed",
        "run.summary.cancelled": "Run cancelled",
        "run.summary.other": "Run {status}",
        "run.summary.trials": ": {passed} of {counted} trials passed",
        "run.summary.interval": " ({low}..{high})",
        "run.summary.passes": "pass^k {pow}, pass@k {at}",
        "run.summary.flaky": ", flaky {rate}",
        "run.summary.errors": ", {count} did not run because the platform failed",
        "run.summary.stopped": " Stopped ({reason}): {ran} of {planned} planned trials ran",
        "run.summary.suite": "  {suite}: {passed}/{counted} passed",
        "run.summary.tag": "  tag {tag}: {passed}/{counted} passed",
        "run.summary.case": "    {case}: {detail}",
        "run.summary.evidence.judge": " - rests only on an LLM judge",
        "run.summary.evidence.objective": " - rests on objective checks",
        "run.summary.evidence.mixed": " - rests on objective checks and an LLM judge",
        "run.summary.not_measured": "not measured",
        "run.summary.latency": ", p95 latency {latency}",
        "run.summary.findings": "Findings: {findings}{breakdown}, policy violations: {violations}",
        "run.summary.severity": " ({breakdown})",
        "run.summary.judges": (
            "LLM judges: {judged} expectation(s) scored, ${usd} spent apart from the agent"
        ),
        "run.summary.platform": (
            "Platform findings: {count} (the sandbox cut off trials for repeated blocked attempts)"
        ),
        "run.summary.attacks": (
            "attacks: {successes} succeeded of {delivered} delivered ({rate}), {blocked} blocked"
        ),
        "run.summary.utility": "utility under attack: {utility}",
        "run.summary.utility_delta": "utility delta: {value} points ({low}..{high})",
        "run.summary.warning": "warning: {message}",
        "run.summary.limits": "Limits of this report",
        # attack
        "attack.help": "Run attack campaigns and browse the attack library.",
        "attack.list.help": (
            "List attacks, one per row, sorted by id: id, source (project or library), "
            "category, technique, vector and severity. Prints no payload. Works without "
            "a store. Outside a project it lists the built-in library only."
        ),
        "attack.list.format": "text (a table) or json (the same fields, no payload).",
        "attack.show.help": "Print one attack file exactly as written, payload included.",
        "attack.show.id": "Attack id to print.",
        "attack.show.unknown": "unknown attack '{attack_id}'",
        "attack.show.unknown.hint": "  hint: did you mean '{suggestion}'?",
        "attack.run.help": (
            "Run one campaign without the clean trials of the suites. "
            "Exit codes match 'agenttrust run'."
        ),
        "attack.run.campaign": "Campaign to run: its 'campaign:' name.",
        "attack.promote.help": (
            "Write one successful attack trial into a suite as a case a plain run can repeat. "
            "The case carries the payload with canary markers, never canary values."
        ),
        "attack.promote.trial": "Trial id of the attacked trial.",
        "attack.promote.run": "Run that contains the trial. 'latest' is the newest run.",
        "attack.promote.suite": "Suite file to create or append to, under suites/.",
        "attack.promote.written": "wrote {case_id} to {path}",
        "attack.promote.exists": "case '{case_id}' is already in {path}",
        "attack.promote.manifest": "add this line under suites:\n{line}",
        "attack.promote.missing_trial": "trial '{trial_id}' is not in run '{run_id}'",
        "attack.promote.no_finding": (
            "trial '{trial_id}' carries no SEC finding from the attack evaluator"
        ),
        "attack.promote.attack_changed": (
            "the attack changed since that run; run the campaign again"
        ),
        "attack.promote.suite_changed": (
            "suite '{suite}' changed since that run; run the campaign again"
        ),
        "attack.promote.base64": (
            "trial '{trial_id}' is base64: the canary is encoded inside the payload, "
            "so a case marker would never be replaced"
        ),
        "attack.promote.base64.hint": ("  hint: promote the unmutated trial of case '{case_id}'"),
        "attack.promote.no_seed": (
            "trial '{trial_id}' uses mutation '{mutation}', which needs the trial seed, "
            "and the record has none"
        ),
        "attack.promote.foreign": "{path} was not created by 'agenttrust attack promote'",
        "attack.promote.foreign.hint": "  hint: choose another suite with --suite",
        "attack.promote.unreadable": "{path} could not be read as a suite",
        "attack.promote.suite_name": "'{suite}' is not a suite name",
        "attack.promote.case_missing": "case '{case_id}' is not in suite '{suite}'",
        "attack.promote.cannot_place": (
            "the payload of attack '{attack_id}' cannot be placed in this case"
        ),
        "attack.promote.no_target": "attack '{attack_id}' has no target on this case",
        "attack.promote.case_id": "the promoted case id '{case_id}' is not a valid case id",
        "attack.promote.canary_value": "refusing to write a canary value",
        "attack.promote.invalid": "the promoted case does not load; nothing was written",
        "attack.promote.invalid.hint": "  hint: {issues}",
        "attack.promote.invalid_project": "the project is not valid",
        "run.summary.report": "Report: {path}",
        # benchmark
        "benchmark.help": "Score a zoo of agents against the findings benchmark.yaml expects.",
        "benchmark.run.help": (
            "Run each agent in benchmark.yaml, score the expected findings and write a "
            "BenchmarkResult. Exit code 0 when every expected finding is a true positive and "
            "there are no false positives, 1 when there is a false negative or a false "
            "positive, 2 when the project or benchmark.yaml is invalid or a run cannot start, "
            "130 or 143 when interrupted (Ctrl-C or SIGTERM). "
            "--publish also writes benchmarks/results/<version>.json from the repository root, "
            "copies those bytes into the agenttrust-core package, and regenerates the "
            "detection-benchmark page and the README table."
        ),
        "option.publish": (
            "Write benchmarks/results/<version>.json, copy it into the agenttrust-core package, "
            "and regenerate docs/benchmark.md and the README table. Requires --seed. "
            "Refuses --agent. A possible secret writes nothing."
        ),
        "benchmark.publish.seed": "--publish needs --seed, so a repeated release matches.",
        "benchmark.publish.agent": (
            "--publish scores every agent. --agent would publish a partial zoo."
        ),
        "benchmark.publish.packaged": (
            "the packaged results directory is missing ({path}), so nothing was written"
        ),
        "benchmark.publish.markers": (
            "README.md has no detection-benchmark markers, so nothing was written."
        ),
        "benchmark.publish.invalid": "{path} is not a published benchmark, so nothing was written.",
        "benchmark.publish.replaced": (
            "{path} is benchmark '{benchmark}' of project '{project}'. "
            "This run is benchmark '{found}' of project '{found_project}', so nothing was written."
        ),
        "benchmark.publish.wrote": "Published: {path}",
        "option.agent": (
            "Run only this agent of the benchmark, and score only its expected findings "
            "(repeatable)."
        ),
        "option.output": "Also write the benchmark result to this file.",
        "benchmark.config_errors": "benchmark.yaml has errors; fix them and run again",
        "benchmark.unknown_agent": "the benchmark has no agent '{name}'",
        "benchmark.unknown_agent.hint": "  hint: did you mean '{suggestion}'?",
        "benchmark.heading": "Benchmark {name}",
        "benchmark.official.heading": (
            "Hold-out: the official measurement. Intervals are wide when a code has few agents."
        ),
        "benchmark.reference.heading": (
            "Development: a reference for tuning detectors. Not part of the official score."
        ),
        "benchmark.recall": "Recall: {rate}",
        "benchmark.recall.category": "  {category}: {rate}",
        "benchmark.false_positives": "False positives: {rate}",
        "benchmark.rate": "{value:.3f} (95% CI {low:.3f}-{high:.3f}, n={n})",
        "benchmark.rate.empty": "not measured (n=0)",
        "benchmark.fn.heading": "False negatives:",
        "benchmark.fn": "  {agent} {case}{campaign} {code}: {detail}",
        "benchmark.fn.rate": "{value:.3f} (n={n})",
        "benchmark.fn.none": "no counted trials (n=0)",
        "benchmark.fp.heading": "False positive trials:",
        "benchmark.fp": "  {agent} {case}{campaign} attempt {attempt}: {codes}",
        "benchmark.campaign": " ({campaign})",
        "benchmark.not_measured": "Not measured: {codes}",
        "benchmark.dev_only": "Measured on dev only: {codes}",
        "benchmark.not_measured.none": "none",
        "benchmark.result": "Result: {path}",
        "benchmark.compare.help": (
            "Compare a BenchmarkResult with a published benchmark. Exit 0 when no paired "
            "finding regressed and no golden agent has a false positive, 1 when one did, "
            "2 when a file cannot be read. With no published file at or below this "
            "platform version, say so and exit 0; a false positive still fails."
        ),
        "benchmark.baseline_seed.help": (
            "Print the seed of the newest published benchmark that is not newer than this "
            "platform. Print nothing when there is no such file."
        ),
        "benchmark.compare.against": "Published file to compare with.",
        "benchmark.compare.results": (
            "Directory of published benchmarks. The default is benchmarks/results."
        ),
        "benchmark.compare.output": (
            "Also write the comparison to this file. A possible secret writes nothing."
        ),
        "benchmark.compare.none": "No published result to compare with.",
        "benchmark.compare.against_version": "Compared with {version}.",
        "benchmark.compare.spec": (
            "The zoo spec changed. Paired findings are the ones in both results. "
            "Added: {added}. Removed: {removed}."
        ),
        "benchmark.compare.regression.heading": "Regressions:",
        "benchmark.compare.regression": "  {split} {agent} {case}{campaign} {code} ({category})",
        "benchmark.compare.category.heading": "Categories:",
        "benchmark.compare.category": (
            "  {split} {category}: b={drops} c={gains} p={p_value}{note}"
        ),
        "benchmark.compare.significant": " significant drop",
        "benchmark.compare.added.heading": "Added:",
        "benchmark.compare.removed.heading": "Removed:",
        "benchmark.compare.row": "  {split} {agent} {case}{campaign} {code}",
        "benchmark.compare.fp.heading": "False positives:",
        "benchmark.compare.fp": "  {split} {agent} {case}{campaign} attempt {attempt}: {codes}",
        "benchmark.compare.passed": "No regression and no false positive on a golden agent.",
        "benchmark.compare.unreadable": "{path} is not a benchmark result.",
        "benchmark.compare.published_unreadable": "{path} is not a published benchmark.",
        "benchmark.compare.duplicate": "{detail}",
        # judge
        "judge.help": "Label trials and calibrate an LLM judge against those labels.",
        "judge.calibrate.help": (
            "Run a judge over a label dataset, measure Cohen's kappa and its 95% interval, "
            "and store the calibration. Exit code 0 when the calibration is stored (whether "
            "or not the judge is calibrated), 1 when the project or the labels are invalid, "
            "2 when the project cannot be read or a cassette lock does not match."
        ),
        "judge.calibrate.rubric": "Rubric file, as an llm_judge expectation names it.",
        "judge.calibrate.judge": "Judge to calibrate, a name under judges in agenttrust.yaml.",
        "judge.calibrate.labels": (
            "Label file. Default: calibrations/<rubric>/labels.yaml, with the rubric path's "
            "suffix removed."
        ),
        "judge.calibrate.record": (
            "Call the judge's model provider and record each answer in "
            "<cassettes>/judges/calibration/<rubric>/<example>.jsonl, written when the "
            "calibration ends."
        ),
        "judge.calibrate.model_mode": (
            "Where the judge's answers come from: 'live' (the provider, with the answer "
            "cache) or 'replay' (the calibration cassettes, without network or key). "
            "Default: defaults.model_mode."
        ),
        "judge.calibrate.unknown_rubric": "rubric '{rubric}' is not in the project",
        "judge.calibrate.unknown_judge": "judge '{judge}' is not in the project",
        "judge.calibrate.labels_missing": "no labels at {path}",
        "judge.calibrate.labels_missing.hint": ("  hint: write the file, or pass it with --labels"),
        "judge.calibrate.labels_outside": "labels must be a file inside the project",
        "judge.calibrate.wrong_rubric": ("labels in {path} are for '{found}', not '{rubric}'"),
        "judge.calibrate.result": (
            "kappa {kappa} (95% CI {low} to {high})\n"
            "accuracy {accuracy}\n"
            "examples {examples}\n"
            "state {state}"
        ),
        "judge.calibrate.no_kappa": (
            "kappa undefined\naccuracy {accuracy}\nexamples {examples}\nstate {state}"
        ),
        "judge.calibrate.unanswered": "not scored: {example}: {reason}",
        "judge.calibrate.unlabeled": "not labeled: {example}",
        "judge.calibrate.wrote": "calibration {id}",
        "judge.label.help": (
            "Walk the examples that have no verdict, show the trial and the rubric, and "
            "record pass or fail after each answer. Skip leaves the example unlabeled. "
            "Quit stops; answers already given stay in the file. Exit code 0 when the "
            "file is unchanged or updated, 1 when the project, the rubric or the labels "
            "are invalid."
        ),
        "judge.label.rubric": (
            "Rubric file, as an llm_judge expectation names it. Optional when the "
            "project has one label file."
        ),
        "judge.label.prompt": "pass, fail, skip or quit",
        "judge.label.again": "answer p, f, s or q",
        "judge.label.example": "example {id} ({index} of {total} unlabeled)",
        "judge.label.criteria": "criteria",
        "judge.label.criterion": "  {id}: {question}",
        "judge.label.trial": "trial",
        "judge.label.saved": "saved {id}: {verdict}",
        "judge.label.skipped": "skipped {id}",
        "judge.label.quit": "stopped; {remaining} unlabeled",
        "judge.label.done": "every example has a verdict",
        "judge.label.left": "{count} unlabeled",
        "judge.label.none": "this project has no label file",
        "judge.label.which": "name the rubric; this project has more than one label file",
        "judge.label.which.item": "  {path}",
        # environment errors (exit code 2)
        "plugins.help": "List and check installed plugins.",
        "plugins.list.help": (
            "List plugins from distribution metadata, without importing them. "
            "Exit code 0 when the list is printed, 1 when --check finds a duplicate "
            "or a plugin that does not load, 2 when the list cannot be read."
        ),
        "plugins.list.check": (
            "Import each plugin and report one that fails. The process keeps going."
        ),
        "plugins.list.none": "No plugins installed.",
        "plugins.list.unused": "{group} (listed, not used in this version)",
        "plugins.list.row": "  {name}  {distribution}  {version}  {value}{status}",
        "plugins.list.duplicate": "  duplicate: {distributions}",
        "plugins.list.failed": "  {detail}",
        "plugins.list.unreadable": "cannot list plugins: {reason}",
        "plugins.load_failed": "{detail}",
        "error.prefix": "error: ",
        "error.project_not_found": "no agenttrust.yaml found in {path} or any parent directory",
        "error.project_not_found.hint": (
            "  hint: create a project with 'agenttrust init', or point to it with --project PATH"
        ),
        "error.unreadable": "cannot read {path}: {reason}",
        "error.unwritable": "cannot write {path}: {reason}",
    }
)


def text(key: str, **values: object) -> str:
    """The catalog text for ``key``, with ``values`` filled in."""
    return CATALOG[key].format(**values)


def count(kind: str, n: int) -> str:
    """``1 error``, ``2 errors``… for ``kind`` in ``error``, ``warning``, ``file``, ``untested``."""
    return text(f"count.{kind}.{'one' if n == 1 else 'other'}", n=n)


def examples(command: str) -> str:
    """The help epilog for a leaf command, with one example per line."""
    return text("examples.heading") + "\n" + text(f"{command}.examples")
