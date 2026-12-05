"""A secret variable is refused outside the sections that may hold one (CFG-017)."""

from __future__ import annotations

import fake_keys
import pytest
from project_files import MANIFEST, ProjectFactory

from agenttrust_core.config import LoadOptions, ResolveMode, load_project, load_project_or_raise
from agenttrust_core.config.diagnostics import ConfigIssue
from agenttrust_core.errors import ConfigValidationError

_HINT = (
    "secrets are accepted only under agent, judges and integrations; "
    "use a plain variable or a literal here"
)


def _with_project(value: str) -> str:
    return MANIFEST.replace("project: demo\n", f"project: {value}\n", 1)


def _texts(issues: tuple[ConfigIssue, ...] | list[ConfigIssue]) -> str:
    return "\n".join(issue.model_dump_json() for issue in issues)


def _cfg017(issues: tuple[ConfigIssue, ...] | list[ConfigIssue]) -> list[ConfigIssue]:
    return [issue for issue in issues if issue.code == "CFG-017"]


@pytest.mark.parametrize(
    ("reference", "name", "environ", "secret"),
    [
        ("${secret:TM_TOKEN}", "TM_TOKEN", {"TM_TOKEN": "hidden-token"}, "hidden-token"),
        ("${SOME_TOKEN}", "SOME_TOKEN", {"SOME_TOKEN": "demo"}, "demo"),
        ("${PLAIN}", "PLAIN", {"PLAIN": fake_keys.OPENAI}, fake_keys.OPENAI),
    ],
)
def test_a_secret_in_project_is_refused(
    make_project: ProjectFactory,
    reference: str,
    name: str,
    environ: dict[str, str],
    secret: str,
) -> None:
    root = make_project({"agenttrust.yaml": _with_project(reference)})
    result = load_project(root, LoadOptions(environ=environ))
    issues = _cfg017(result.issues)
    assert [(issue.path, issue.line, issue.column, issue.severity) for issue in issues] == [
        ("project", 2, 10, "error")
    ]
    assert issues[0].message == f"variable '{name}' is a secret and cannot be used in 'project'"
    assert issues[0].suggestion == _HINT
    assert secret not in _texts(result.issues)
    assert result.project is None


def test_a_secret_under_defaults_is_refused(make_project: ProjectFactory) -> None:
    manifest = MANIFEST.replace(
        "agent:\n",
        "defaults:\n  cassettes: ${secret:CASSETTE_DIR}\nagent:\n",
        1,
    )
    root = make_project({"agenttrust.yaml": manifest})
    result = load_project(root, LoadOptions(environ={"CASSETTE_DIR": "recorded"}))
    issues = _cfg017(result.issues)
    assert [(issue.path, issue.message) for issue in issues] == [
        (
            "defaults.cassettes",
            "variable 'CASSETTE_DIR' is a secret and cannot be used in 'defaults.cassettes'",
        )
    ]
    assert "recorded" not in _texts(issues)
    assert result.project is None


def test_secrets_in_agent_judges_and_integrations_are_accepted(
    make_project: ProjectFactory,
) -> None:
    manifest = MANIFEST.replace(
        "    name: small-model\n",
        "    name: small-model\n    params:\n      api_key: ${secret:API_KEY}\n",
    ).replace(
        "  default: { provider: openai, name: judge-model }\n",
        "  default:\n"
        "    provider: openai\n"
        "    name: judge-model\n"
        "    params: { api_key: '${secret:JUDGE_KEY}' }\n",
    )
    manifest += 'integrations:\n  aws: {token: "${secret:AWS_TOKEN}"}\n'
    root = make_project({"agenttrust.yaml": manifest})
    result = load_project(
        root,
        LoadOptions(environ={"API_KEY": "k", "JUDGE_KEY": "judge-key", "AWS_TOKEN": "arn:role"}),
    )
    assert _cfg017(result.issues) == []
    assert result.project is not None


def test_a_plain_variable_in_project_still_works(make_project: ProjectFactory) -> None:
    root = make_project({"agenttrust.yaml": _with_project("${PROJECT_ID}")})
    project = load_project_or_raise(root, LoadOptions(environ={"PROJECT_ID": "demo"}))
    assert project.manifest.project == "demo"
    assert all(not use.secret for use in project.variables)


def test_lenient_mode_still_reports_the_secret_as_an_error(make_project: ProjectFactory) -> None:
    root = make_project({"agenttrust.yaml": _with_project("${secret:TM_TOKEN}")})
    result = load_project(
        root,
        LoadOptions(environ={"TM_TOKEN": "hidden-token"}, resolve=ResolveMode.LENIENT),
    )
    issues = _cfg017(result.issues)
    assert [issue.severity for issue in issues] == ["error"]
    assert result.project is None
    assert "hidden-token" not in _texts(result.issues)


def test_load_project_or_raise_hides_the_secret_value(make_project: ProjectFactory) -> None:
    root = make_project({"agenttrust.yaml": _with_project("${PLAIN}")})
    with pytest.raises(ConfigValidationError) as raised:
        load_project_or_raise(root, LoadOptions(environ={"PLAIN": fake_keys.OPENAI}))
    assert fake_keys.OPENAI not in str(raised.value)
    assert fake_keys.OPENAI not in _texts(raised.value.issues)
    assert any(issue.code == "CFG-017" and issue.path == "project" for issue in raised.value.issues)


def test_off_mode_does_not_check_secrets(make_project: ProjectFactory) -> None:
    root = make_project({"agenttrust.yaml": _with_project("${secret:TM_TOKEN}")})
    result = load_project(
        root, LoadOptions(environ={"TM_TOKEN": "hidden-token"}, resolve=ResolveMode.OFF)
    )
    assert _cfg017(result.issues) == []
