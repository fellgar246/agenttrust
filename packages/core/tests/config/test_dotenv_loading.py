"""Variables from ``.env``, secrets detected by value and literal keys (``CFG-W04``)."""

from __future__ import annotations

import os
from pathlib import Path

import fake_keys
from project_files import MANIFEST, ProjectFactory

from agenttrust_core.config import LoadOptions, load_project, load_project_or_raise
from agenttrust_core.config.diagnostics import IssueCode
from agenttrust_core.config.interpolation import find_literal_secrets
from agenttrust_core.config.positions import PositionIndex
from agenttrust_core.config.yaml_io import parse_yaml

VARIABLES = MANIFEST.replace(
    "    name: small-model\n",
    "    name: ${AGENT_MODEL:-default-model}\n"
    "    params:\n"
    "      api_key: ${secret:API_KEY}\n"
    "      endpoint: ${ENDPOINT}\n",
)


DOTENV_KEY = "dotenv-" + "value-1234"  # assembled so secret scanners skip it


def _uses(
    root: Path, environ: dict[str, str], **options: bool
) -> dict[str, tuple[str, str | None]]:
    project = load_project_or_raise(root, LoadOptions(environ=environ, **options))
    return {use.name: (use.source, use.value) for use in project.variables}


def test_dotenv_fills_unset_variables(make_project: ProjectFactory) -> None:
    root = make_project(
        {
            "agenttrust.yaml": VARIABLES,
            ".env": "AGENT_MODEL=from-dotenv\n"
            + f"API_KEY={DOTENV_KEY}\n"
            + "ENDPOINT=https://e.example.com\n",
        }
    )
    project = load_project_or_raise(root, LoadOptions(environ={}))
    assert project.manifest.agent.model.name == "from-dotenv"
    assert _uses(root, {}) == {
        "AGENT_MODEL": ("dotenv", "from-dotenv"),
        "API_KEY": ("dotenv", None),
        "ENDPOINT": ("dotenv", "https://e.example.com"),
    }
    assert list(project.secrets.values()) == [DOTENV_KEY]


def test_environment_wins_over_dotenv_which_wins_over_default(
    make_project: ProjectFactory,
) -> None:
    root = make_project(
        {"agenttrust.yaml": VARIABLES, ".env": "API_KEY=from-dotenv\nENDPOINT=dotenv\n"}
    )
    uses = _uses(root, {"API_KEY": "from-env", "ENDPOINT": "env"})
    assert uses["ENDPOINT"] == ("env", "env")
    assert uses["API_KEY"] == ("env", None)
    assert uses["AGENT_MODEL"] == ("default", "default-model")
    empty = _uses(root, {"ENDPOINT": ""})  # set but empty still wins
    assert empty["ENDPOINT"] == ("env", "")


def test_dotenv_is_not_exported(make_project: ProjectFactory) -> None:
    root = make_project(
        {"agenttrust.yaml": VARIABLES, ".env": "AT_DOTENV_ONLY=1\nAPI_KEY=k\nENDPOINT=e\n"}
    )
    load_project_or_raise(root, LoadOptions(environ={}))
    load_project_or_raise(root)  # the process environment as well
    assert "AT_DOTENV_ONLY" not in os.environ


def test_dotenv_can_be_turned_off(make_project: ProjectFactory) -> None:
    root = make_project({"agenttrust.yaml": VARIABLES, ".env": "API_KEY=k\nENDPOINT=e\n"})
    result = load_project(root, LoadOptions(environ={}, dotenv=False))
    undefined = [i for i in result.issues if i.code == IssueCode.UNDEFINED_VARIABLE]
    assert [i.path for i in undefined] == [
        "agent.model.params.api_key",
        "agent.model.params.endpoint",
    ]
    assert "or in .env" in undefined[0].suggestion


def test_dotenv_problems_are_reported(make_project: ProjectFactory) -> None:
    root = make_project(
        {
            "agenttrust.yaml": VARIABLES,
            ".env": "API_KEY=k\nENDPOINT=e\nthis line leaks sk-nothing\n",
        }
    )
    result = load_project(root, LoadOptions(environ={}))
    assert result.ok
    (issue,) = [i for i in result.issues if i.file == ".env"]
    assert (issue.code, issue.line) == (IssueCode.INVALID_DOTENV_LINE, 3)
    assert "leaks" not in issue.message
    assert ".env" not in result.files
    assert result.project is not None
    assert ".env" not in result.project.files  # never hashed or snapshotted


def test_value_that_looks_like_a_key_is_a_secret(make_project: ProjectFactory) -> None:
    root = make_project({"agenttrust.yaml": VARIABLES})
    environ = {"API_KEY": "k", "ENDPOINT": fake_keys.RANDOM_TOKEN, "AGENT_MODEL": fake_keys.AWS}
    project = load_project_or_raise(root, LoadOptions(environ=environ))
    secret = {use.name: use.secret for use in project.variables}
    assert secret == {"AGENT_MODEL": True, "API_KEY": True, "ENDPOINT": True}
    assert all(use.value is None for use in project.variables)
    assert set(project.secrets.values()) == {"k", fake_keys.RANDOM_TOKEN, fake_keys.AWS}


def test_literal_key_in_the_manifest_is_a_warning(make_project: ProjectFactory) -> None:
    manifest = MANIFEST.replace(
        "    name: small-model\n",
        "    name: small-model\n"
        "    params:\n"
        f"      api_key: {fake_keys.OPENAI}\n"
        f"      header: 'Bearer ${{TOKEN_PREFIX:-x}} {fake_keys.GITHUB}'\n"
        "      from_env: ${secret:REAL}\n",
    )
    root = make_project({"agenttrust.yaml": manifest})
    result = load_project(root, LoadOptions(environ={"REAL": fake_keys.ANTHROPIC}))
    assert result.ok
    lines = manifest.splitlines()
    line_of = {
        key: 1 + next(n for n, line in enumerate(lines) if f" {key}:" in line)
        for key in ("api_key", "header")
    }
    literal = [i for i in result.issues if i.code == IssueCode.LITERAL_SECRET]
    assert [(i.path, i.line, i.message) for i in literal] == [
        (
            "agent.model.params.api_key",
            line_of["api_key"],
            "value looks like a real OpenAI API key",
        ),
        ("agent.model.params.header", line_of["header"], "value looks like a real GitHub token"),
    ]
    assert all(fake_keys.OPENAI not in i.model_dump_json() for i in literal)
    assert result.project is not None
    assert set(result.project.secrets.names()) == {
        "REAL",
        "TOKEN_PREFIX",  # secret by name
        "literal:agent.model.params.api_key",
        "literal:agent.model.params.header",
    }
    assert fake_keys.GITHUB in set(result.project.secrets.values())


def test_literal_scan_ignores_references_and_bad_syntax() -> None:
    parsed = parse_yaml(
        f"a: ${{secret:{'X'}}}\nb: '${{broken {fake_keys.AWS}'\nc: [1, true]\n".encode(), "m.yaml"
    )
    issues = find_literal_secrets(parsed.tree, file="m.yaml", positions=parsed.positions)
    assert [(i.path, i.message) for i in issues] == [
        ("b", "value looks like a real AWS access key id")
    ]
    assert find_literal_secrets({"x": "plain"}, file="m", positions=PositionIndex()) == ()
