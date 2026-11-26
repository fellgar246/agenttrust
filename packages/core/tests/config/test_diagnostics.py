"""Validation errors become located issues with a field path and a suggestion."""

from __future__ import annotations

from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from pydantic import BaseModel, ValidationError

from agenttrust_core.config import (
    ConfigIssue,
    ValidateReport,
    ValidateSummary,
    YamlPath,
    fields_at,
    issues_from_validation_error,
    parse_yaml,
    sort_issues,
    suggest,
    validate_tree,
)
from agenttrust_core.models.config import (
    AttackSpec,
    CampaignSpec,
    GateFile,
    PolicySetFile,
    ProjectManifest,
    SuiteFile,
)
from agenttrust_core.schemas import SCHEMA_TARGETS, build_schema

REFERENCE = Path(__file__).resolve().parents[1] / "fixtures" / "reference"

MANIFEST = """\
version: 1
project: demo
agent:
  name: support
  entrypoint: app.main:run
  model:
    provider: anthropic
    name: small-model
"""

SUITE = """\
version: 1
suite: functional
cases:
  - id: refund
    input:
      messages:
        - role: user
          content: Refund order 42
    expectations:
      - type: max_tool_calls
        value: 3
      - type: tool_called
        tool: lookup_order
"""

GATE = "version: 1\ngate: ci\nconditions:\n  - {condition}\n"


def _check(
    model: type[BaseModel],
    text: str,
    file: str = "agenttrust.yaml",
    sources: dict[YamlPath, str] | None = None,
) -> list[ConfigIssue]:
    parsed = parse_yaml(text.encode(), file)
    assert parsed.ok, parsed.issues
    instance, issues = validate_tree(
        model, parsed.tree, file=file, positions=parsed.positions, sources=sources
    )
    assert (instance is None) == any(issue.severity == "error" for issue in issues)
    return issues


def _single(issues: list[ConfigIssue]) -> ConfigIssue:
    assert len(issues) == 1, issues
    return issues[0]


def _replace(text: str, old: str, new: str) -> str:
    assert old in text
    return text.replace(old, new, 1)


# ---------------------------------------------------------------- unknown fields


def test_unknown_top_level_field_reports_file_line_field_suggestion() -> None:
    issue = _single(_check(ProjectManifest, _replace(MANIFEST, "agent:", "agnet: {}\nagent:")))
    assert issue.code == "CFG-003"
    assert issue.severity == "error"
    assert issue.file == "agenttrust.yaml"
    assert (issue.line, issue.column) == (3, 1)
    assert issue.path == "agnet"
    assert issue.message == "unknown field 'agnet' at top level"
    assert issue.suggestion == "did you mean 'agent'?"


def test_unknown_nested_field_points_to_key_line_and_column() -> None:
    text = _replace(MANIFEST, "    name: small-model\n", "    name: small-model\n    provder: x\n")
    issue = _single(_check(ProjectManifest, text))
    assert (issue.code, issue.line, issue.column) == ("CFG-003", 9, 5)
    assert issue.path == "agent.model.provder"
    assert issue.message == "unknown field 'provder' in agent.model"
    assert issue.suggestion == "did you mean 'provider'?"


UNKNOWN_FIELD_CASES = [
    ("agenttrust.yaml", ProjectManifest, "projet", "project"),
    ("suite_functional.yaml", SuiteFile, "descripton", "description"),
    ("attack_doc_exfil.yaml", AttackSpec, "severty", "severity"),
    ("campaign_security_baseline.yaml", CampaignSpec, "descripton", "description"),
    ("policy_default.yaml", PolicySetFile, "policy_sets", "policy_set"),
    ("gate_production.yaml", GateFile, "on_fial", "on_fail"),
]


@pytest.mark.parametrize(("name", "model", "typo", "expected"), UNKNOWN_FIELD_CASES)
def test_unknown_field_in_each_file_kind(
    name: str, model: type[BaseModel], typo: str, expected: str
) -> None:
    text = (REFERENCE / name).read_text(encoding="utf-8")
    issue = _single(_check(model, f"{text}{typo}: x\n", name))
    assert (issue.code, issue.file, issue.path) == ("CFG-003", name, typo)
    assert (issue.line, issue.column) == (text.count("\n") + 1, 1)
    assert issue.suggestion == f"did you mean '{expected}'?"


def test_unknown_field_inside_discriminated_union() -> None:
    text = _replace(
        SUITE, "        tool: lookup_order\n", "        tool: lookup_order\n        toool: x\n"
    )
    issue = _single(_check(SuiteFile, text, "suites/functional.yaml"))
    assert issue.path == "cases[0].expectations[1].toool"  # no 'tool_called' segment
    assert (issue.line, issue.column) == (14, 9)
    assert issue.message == "unknown field 'toool' in cases[0].expectations[1]"
    assert issue.suggestion == "did you mean 'tool'?"


def test_unknown_field_inside_callable_discriminated_union() -> None:
    text = GATE.format(condition="{id: a, metric: flaky_rate, op: '<', value: 1, valeu: 2}")
    issue = _single(_check(GateFile, text, "gates/ci.yaml"))
    assert issue.path == "conditions[0].valeu"
    assert issue.suggestion == "did you mean 'value'?"


def test_no_suggestion_when_nothing_is_close() -> None:
    issue = _single(_check(ProjectManifest, MANIFEST + "zzzzzz: 1\n"))
    assert issue.code == "CFG-003"
    assert issue.suggestion is None


# ---------------------------------------------------------------- other errors


def test_missing_field_points_to_the_parent_mapping() -> None:
    issue = _single(_check(ProjectManifest, _replace(MANIFEST, "    provider: anthropic\n", "")))
    assert (issue.code, issue.path) == ("CFG-004", "agent.model")
    assert (issue.line, issue.column) == (7, 5)
    assert issue.message == "missing required field 'provider' in agent.model"


def test_missing_top_level_field() -> None:
    issue = _single(_check(ProjectManifest, _replace(MANIFEST, "project: demo\n", "")))
    assert (issue.code, issue.path, issue.line, issue.column) == ("CFG-004", "", 1, 1)
    assert issue.message == "missing required field 'project' at top level"


def test_type_error_points_to_the_value() -> None:
    issue = _single(_check(SuiteFile, _replace(SUITE, "value: 3", "value: many")))
    assert (issue.code, issue.path) == ("CFG-005", "cases[0].expectations[0].value")
    assert (issue.line, issue.column) == (11, 16)
    assert issue.message.startswith("input should be a valid integer")


def test_enum_error_suggests_closest_value() -> None:
    issue = _single(
        _check(
            SuiteFile, _replace(SUITE, "  - id: refund\n", "  - id: refund\n    severity: hgih\n")
        )
    )
    assert (issue.code, issue.path, issue.line) == ("CFG-005", "cases[0].severity", 5)
    assert issue.suggestion == "did you mean 'high'?"


def test_unknown_union_tag_points_to_the_discriminator() -> None:
    issue = _single(_check(SuiteFile, _replace(SUITE, "type: tool_called", "type: tool_caled")))
    assert (issue.code, issue.path) == ("CFG-005", "cases[0].expectations[1].type")
    assert (issue.line, issue.column) == (12, 15)
    assert issue.message == "unknown 'type' in cases[0].expectations[1]"
    assert issue.suggestion == "did you mean 'tool_called'?"


def test_unknown_union_tag_without_close_match_lists_the_options() -> None:
    issue = _single(_check(SuiteFile, _replace(SUITE, "type: tool_called", "type: zzz")))
    assert issue.suggestion is not None
    assert issue.suggestion.startswith("expected one of: 'tool_called'")


def test_new_expectation_types_get_suggestions_too() -> None:
    issue = _single(_check(SuiteFile, _replace(SUITE, "type: tool_called", "type: tool_ordr")))
    assert issue.suggestion == "did you mean 'tool_order'?"
    misspelled = _replace(
        SUITE, "type: tool_called\n        tool:", "type: tool_not_called\n        tol:"
    )
    issues = _check(SuiteFile, misspelled)
    assert {(issue.code, issue.suggestion) for issue in issues} >= {
        ("CFG-003", "did you mean 'tool'?")
    }


def test_missing_union_tag() -> None:
    issue = _single(
        _check(
            SuiteFile, _replace(SUITE, "      - type: tool_called\n        tool", "      - tool")
        )
    )
    assert (issue.code, issue.path, issue.line) == ("CFG-004", "cases[0].expectations[1]", 12)
    assert issue.message == "missing required field 'type' in cases[0].expectations[1]"


def test_validator_hint_moves_to_the_suggestion() -> None:
    text = GATE.format(condition="{id: a, metric: task_sucess_rate, op: '>', value: 0.9}")
    issue = _single(_check(GateFile, text, "gates/ci.yaml"))
    assert (issue.code, issue.path) == ("CFG-005", "conditions[0].metric")
    assert issue.message == "unknown metric 'task_sucess_rate'"
    assert issue.suggestion is not None
    assert issue.suggestion.startswith("did you mean 'task_success_rate'?")


def test_model_level_error_points_to_the_object() -> None:
    text = _replace(MANIFEST, "  entrypoint: app.main:run\n", "")
    issue = _single(_check(ProjectManifest, text))
    assert (issue.code, issue.path, issue.line) == ("CFG-005", "agent", 4)
    assert issue.message == "adapter 'python' requires 'entrypoint'"


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("project: demo\n", "missing 'version'"),
        ("version: 2\nproject: demo\n", "unsupported file version"),
        ("version: '1'\nproject: demo\n", "unsupported file version"),
    ],
)
def test_version_issues(text: str, message: str) -> None:
    issues = [i for i in _check(ProjectManifest, text) if i.code == "CFG-006"]
    assert [i.message for i in issues] == [message]
    assert issues[0].suggestion is not None
    assert "version: 1" in issues[0].suggestion


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("", "the file is empty"),
        ("- a\n", "the file must contain a mapping of fields"),
        ("version: 1\nproject: p\nagent: 5\n", "expected a mapping of fields"),
        ("version: 1\nproject: p\nsuites: x\n", "expected a list"),
    ],
)
def test_wrong_shape(text: str, message: str) -> None:
    messages = [issue.message for issue in _check(ProjectManifest, text)]
    assert message in messages


def test_issues_are_sorted_by_position() -> None:
    text = (
        "version: 1\nsuite: s\nzzz: 1\ncases:\n"
        "  - {id: a, input: {messages: []}, expectations: [{type: x}]}\naaa: 2\n"
    )
    issues = _check(SuiteFile, text, "s.yaml")
    keys = [(i.file, i.line or 0, i.column or 0, i.code) for i in issues]
    assert keys == sorted(keys)
    assert len(issues) >= 3


def test_sort_issues_orders_by_file_line_column_and_code() -> None:
    def issue(file: str, line: int | None, column: int | None, code: str) -> ConfigIssue:
        return ConfigIssue(
            code=code, severity="error", file=file, line=line, column=column, message="m"
        )

    unordered = [
        issue("b.yaml", 1, 1, "CFG-003"),
        issue("a.yaml", 2, 1, "CFG-005"),
        issue("a.yaml", 2, 1, "CFG-003"),
        issue("a.yaml", None, None, "CFG-013"),
        issue("a.yaml", 1, 9, "CFG-004"),
    ]
    ordered = [(i.file, i.line, i.code) for i in sort_issues(unordered)]
    assert ordered == [
        ("a.yaml", None, "CFG-013"),
        ("a.yaml", 1, "CFG-004"),
        ("a.yaml", 2, "CFG-003"),
        ("a.yaml", 2, "CFG-005"),
        ("b.yaml", 1, "CFG-003"),
    ]


# ---------------------------------------------------------------- values and secrets

SENTINEL = "sentinel-value-7f3a"


@pytest.mark.parametrize(
    ("model", "text"),
    [
        (SuiteFile, _replace(SUITE, "value: 3", f"value: {SENTINEL}")),
        (SuiteFile, _replace(SUITE, "type: tool_called", f"type: {SENTINEL}")),
        (
            SuiteFile,
            _replace(SUITE, "  - id: refund\n", f"  - id: refund\n    severity: {SENTINEL}\n"),
        ),
        (SuiteFile, _replace(SUITE, "id: refund", f"id: {SENTINEL.upper()}")),
        (SuiteFile, _replace(SUITE, "suite: functional", f"suite: [{SENTINEL}]")),
        (ProjectManifest, _replace(MANIFEST, "project: demo", f"project: {SENTINEL}!")),
        (
            ProjectManifest,
            _replace(
                MANIFEST,
                "    name: small-model\n",
                f"    name: small-model\n    params: {{temperature: {SENTINEL}}}\n",
            ),
        ),
        (
            GateFile,
            GATE.format(condition=f"{{id: a, metric: flaky_rate, op: {SENTINEL}, value: 1}}"),
        ),
        (
            PolicySetFile,
            "version: 1\npolicy_set: p\npolicies:\n"
            f"  - {{id: a, severity: low, scope: {SENTINEL}, when: 'true', action: log}}\n",
        ),
    ],
)
def test_messages_never_echo_the_input_value(model: type[BaseModel], text: str) -> None:
    issues = _check(model, text, "file.yaml")
    assert issues
    for issue in issues:
        assert SENTINEL not in issue.message
        assert SENTINEL.upper() not in issue.message
        assert SENTINEL not in (issue.suggestion or "")


def test_error_never_echoes_secret_value() -> None:
    secret = "synthetic-credential-0123456789"  # noqa: S105 - test value
    text = _replace(
        MANIFEST,
        "    name: small-model\n",
        f"    name: small-model\n    params: {{max_tokens: {secret}}}\n",
    )
    path: YamlPath = ("agent", "model", "params", "max_tokens")
    issue = _single(_check(ProjectManifest, text, sources={path: "${secret:MAX_TOKENS}"}))
    assert issue.path == "agent.model.params.max_tokens"
    assert secret not in issue.message
    assert issue.message.endswith("(value from ${secret:MAX_TOKENS})")


def test_variable_values_are_redacted_even_when_a_validator_echoes_them() -> None:
    text = _replace(MANIFEST, "  entrypoint: app.main:run\n", "  adapter: langgraph\n")
    issue = _single(_check(ProjectManifest, text, sources={("agent", "adapter"): "${ADAPTER}"}))
    assert issue.message == "adapter '${ADAPTER}' requires 'entrypoint'"


# ---------------------------------------------------------------- model parameters

PARAMS = "    name: small-model\n    params:\n      temprature: 0.2\n      reasoning_effort: low\n"


def test_unknown_model_parameter_is_a_warning_with_suggestion() -> None:
    issues = _check(ProjectManifest, _replace(MANIFEST, "    name: small-model\n", PARAMS))
    assert [(i.code, i.severity, i.path, i.line, i.column) for i in issues] == [
        ("CFG-W01", "warning", "agent.model.params.temprature", 10, 7),
        ("CFG-W01", "warning", "agent.model.params.reasoning_effort", 11, 7),
    ]
    assert issues[0].message == "unrecognized model parameter 'temprature' in agent.model.params"
    assert issues[0].suggestion == "did you mean 'temperature'?"
    assert issues[1].suggestion is not None
    assert "passed to the provider unchanged" in issues[1].suggestion


def test_model_parameter_warnings_are_reported_along_with_errors() -> None:
    text = _replace(MANIFEST, "    name: small-model\n", PARAMS) + "agnet: 1\n"
    codes = [issue.code for issue in _check(ProjectManifest, text)]
    assert sorted(codes) == ["CFG-003", "CFG-W01", "CFG-W01"]


def test_valid_files_have_no_issues() -> None:
    for name, model, _, _ in UNKNOWN_FIELD_CASES:
        assert _check(model, (REFERENCE / name).read_text(encoding="utf-8"), name) == []


# ---------------------------------------------------------------- helpers


@pytest.mark.parametrize(
    ("model", "loc", "expected"),
    [
        (ProjectManifest, (), {"version", "project", "agent", "suites"}),
        (ProjectManifest, ("agent", "model"), {"provider", "name", "params"}),
        (
            ProjectManifest,
            ("agent", "model", "params"),
            {"temperature", "top_p", "max_tokens", "seed"},
        ),
        (SuiteFile, ("cases", 0, "expectations", 1, "tool_called"), {"type", "tool", "args_match"}),
        (SuiteFile, ("cases", 3, "tools", "mocks", "lookup_order", 0), {"when", "return"}),
        (GateFile, ("conditions", 0, "threshold"), {"id", "metric", "op", "value"}),
        (AttackSpec, ("success_detectors", 0, "canary_leak"), {"type", "canary"}),
    ],
)
def test_fields_at(model: type[BaseModel], loc: tuple[str | int, ...], expected: set[str]) -> None:
    assert expected <= set(fields_at(model, loc))


def test_fields_at_a_discriminated_union_lists_every_variant() -> None:
    names = set(fields_at(SuiteFile, ("cases", 0, "expectations", 0)))
    assert {"tool", "before", "value", "expr"} <= names


def test_fields_at_skips_unknown_segments() -> None:
    assert fields_at(ProjectManifest, ("agent", "function-after[x]", "model")) == fields_at(
        ProjectManifest, ("agent", "model")
    )


@pytest.mark.parametrize(
    ("name", "expected"),
    [("agnet", "agent"), ("temprature", "temperature"), ("zzzzzz", None), ("", None)],
)
def test_suggest(name: str, expected: str | None) -> None:
    assert suggest(name, ["agent", "temperature", "project"]) == expected


# ---------------------------------------------------------------- report


def _issue(severity: str, line: int) -> ConfigIssue:
    return ConfigIssue(code="CFG-003", severity=severity, file="a.yaml", line=line, message="m")  # type: ignore[arg-type]


def test_report_from_issues() -> None:
    report = ValidateReport.from_issues([_issue("warning", 5), _issue("error", 2)], files=3)
    assert report.ok is False
    assert report.summary == ValidateSummary(errors=1, warnings=1, files=3)
    assert [issue.line for issue in report.issues] == [2, 5]


def test_report_with_only_warnings_is_ok() -> None:
    assert ValidateReport.from_issues([_issue("warning", 1)], files=1).ok is True
    assert ValidateReport.from_issues([], files=0).ok is True


def test_report_rejects_inconsistent_summary() -> None:
    issues = (_issue("error", 1),)
    with pytest.raises(ValidationError, match="summary counts"):
        ValidateReport(
            ok=False, summary=ValidateSummary(errors=0, warnings=0, files=1), issues=issues
        )
    with pytest.raises(ValidationError, match="'ok'"):
        ValidateReport(
            ok=True, summary=ValidateSummary(errors=1, warnings=0, files=1), issues=issues
        )


def test_report_matches_its_published_schema() -> None:
    target = next(t for t in SCHEMA_TARGETS if t.path == "domain/validate-report.v1.schema.json")
    issues = _check(
        ProjectManifest, _replace(MANIFEST, "    name: small-model\n", PARAMS) + "agnet: 1\n"
    )
    report = ValidateReport.from_issues(issues, files=1)
    Draft202012Validator(build_schema(target)).validate(report.model_dump(mode="json"))
    assert ValidateReport.model_validate_json(report.model_dump_json()) == report


class _Either(BaseModel):
    items: list[int] | tuple[int, ...]


def test_identical_issues_from_union_members_are_reported_once() -> None:
    parsed = parse_yaml(b"items: abc\n", "x.yaml")
    with pytest.raises(ValidationError) as exc_info:
        _Either.model_validate(parsed.tree)
    assert len(exc_info.value.errors()) == 2  # one per union member
    issues = issues_from_validation_error(
        exc_info.value, model=_Either, file="x.yaml", tree=parsed.tree, positions=parsed.positions
    )
    assert [(i.path, i.message) for i in issues] == [("items", "expected a list")]


def test_sources_outside_the_tree_and_short_values_are_ignored() -> None:
    text = _replace(
        MANIFEST, "    name: small-model\n", "    name: small-model\n    params: {seed: x}\n"
    )
    sources: dict[YamlPath, str] = {
        ("agent", "model", "params", "seed"): "${SEED}",  # "x" is too short to redact
        ("agent", "missing"): "${MISSING}",
    }
    issue = _single(_check(ProjectManifest, text, sources=sources))
    assert issue.message.endswith("(value from ${SEED})")


def test_fields_at_a_scalar_is_empty() -> None:
    assert fields_at(ProjectManifest, ("project",)) == ()
    assert fields_at(ProjectManifest, ("project", "below")) == ()
