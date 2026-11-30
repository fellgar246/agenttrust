"""``agenttrust init`` logic: example project, .gitignore merge and pre-commit scanner."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from ruamel.yaml import YAML

from agenttrust_core.config import LoadOptions, load_project
from agenttrust_core.scaffold import (
    GITIGNORE_RULES,
    GITLEAKS_REPO,
    GITLEAKS_REV,
    SCHEMAS_DIR,
    InitAction,
    PrecommitConfigError,
    init_project,
    merge_gitignore,
    merge_precommit,
    project_slug,
)

REPO = Path(__file__).resolve().parents[3]
EXAMPLES = ("agenttrust.yaml", "suites/smoke.yaml", "policies/default.yaml", "gates/default.yaml")


def _actions(directory: Path, **options: bool) -> dict[str, InitAction]:
    return {step.path: step.action for step in init_project(directory, **options).steps}


# ---------------------------------------------------------------- .gitignore


def test_gitignore_from_nothing() -> None:
    text, added = merge_gitignore(None)
    assert added == GITIGNORE_RULES
    assert text.splitlines() == ["# AgentTrust: local results and secrets", *GITIGNORE_RULES]
    assert merge_gitignore("  \n") == (text, GITIGNORE_RULES)


def test_gitignore_keeps_every_existing_line_in_order() -> None:
    existing = "# mine\nnode_modules/\n.env\n\n*.log"
    text, added = merge_gitignore(existing)
    assert added == (".agenttrust/", ".env.*", "!.env.example")
    assert text.startswith(existing + "\n")
    assert text.splitlines()[:5] == existing.splitlines()
    assert merge_gitignore(text) == (text, ())  # idempotent


def test_gitignore_keeps_windows_line_endings() -> None:
    text, _ = merge_gitignore("build/\r\n")
    assert text == "build/\r\n\r\n# AgentTrust: local results and secrets\r\n" + "".join(
        f"{rule}\r\n" for rule in GITIGNORE_RULES
    )


def test_gitignore_negation_stays_after_the_env_rules() -> None:
    text, added = merge_gitignore("!.env.example\n.agenttrust/\n")
    assert added == (".env", ".env.*", "!.env.example")
    lines = text.splitlines()
    assert lines.index(".env.*") < len(lines) - 1 - lines[::-1].index("!.env.example")


def test_commented_rules_do_not_count() -> None:
    _, added = merge_gitignore("# .env\n#.agenttrust/\n")
    assert added == GITIGNORE_RULES


# ---------------------------------------------------------------- pre-commit


def test_precommit_template_pins_gitleaks_like_this_repository() -> None:
    created = merge_precommit(None)
    assert created is not None
    (repo,) = YAML(typ="safe").load(created)["repos"]
    assert repo == {"repo": GITLEAKS_REPO, "rev": GITLEAKS_REV, "hooks": [{"id": "gitleaks"}]}
    assert re.fullmatch(r"[0-9a-f]{40}", GITLEAKS_REV)
    ours = YAML(typ="safe").load((REPO / ".pre-commit-config.yaml").read_text(encoding="utf-8"))
    assert {"repo": GITLEAKS_REPO, "rev": GITLEAKS_REV} in [
        {"repo": r["repo"], "rev": r.get("rev")} for r in ours["repos"]
    ]
    assert merge_precommit("\n") == created


def test_precommit_is_completed_keeping_comments() -> None:
    existing = (
        "# team hooks\n"
        "default_stages: [pre-commit]\n"
        "repos:\n"
        "  - repo: https://github.com/pre-commit/pre-commit-hooks\n"
        "    rev: v5.0.0  # keep me\n"
        "    hooks:\n"
        "      - id: end-of-file-fixer\n"
    )
    completed = merge_precommit(existing)
    assert completed is not None
    assert completed.startswith(existing)
    assert f"  - repo: {GITLEAKS_REPO}\n    rev: {GITLEAKS_REV}  # v8.30.1\n" in completed
    assert merge_precommit(completed) is None


def test_precommit_entries_that_are_not_mappings_are_ignored() -> None:
    completed = merge_precommit("repos:\n  - just-a-string\n")
    assert completed is not None
    assert YAML(typ="safe").load(completed)["repos"][0] == "just-a-string"


def test_precommit_without_repos_gets_the_list() -> None:
    completed = merge_precommit('minimum_pre_commit_version: "3.0"\n')
    assert completed is not None
    assert YAML(typ="safe").load(completed)["repos"][0]["repo"] == GITLEAKS_REPO


@pytest.mark.parametrize("url", [GITLEAKS_REPO, GITLEAKS_REPO + ".git", GITLEAKS_REPO + "/"])
def test_existing_gitleaks_is_left_alone(url: str) -> None:
    existing = f"repos:\n  - repo: {url}\n    rev: v8.0.0\n    hooks: [{{id: gitleaks}}]\n"
    assert merge_precommit(existing) is None


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("repos: [unclosed\n", "not valid YAML"),
        ("- just\n- a list\n", "top level is not a mapping"),
        ("repos: not-a-list\n", "'repos' is not a list"),
    ],
)
def test_unusable_precommit_config(text: str, reason: str) -> None:
    with pytest.raises(PrecommitConfigError, match=reason):
        merge_precommit(text)


# ---------------------------------------------------------------- example project


@pytest.mark.parametrize(
    ("name", "slug"),
    [
        ("support-agent", "support-agent"),
        ("My Agent_v2", "my-agent-v2"),
        ("--weird!!name--", "weird-name"),
        ("café", "caf"),
        ("x" * 80, "x" * 63),
        ("!!!", "my-project"),
    ],
)
def test_project_slug(name: str, slug: str) -> None:
    assert project_slug(name) == slug


def test_init_in_an_empty_directory(tmp_path: Path) -> None:
    project = tmp_path / "Support Bot"
    actions = _actions(project)
    assert actions == {
        **dict.fromkeys(EXAMPLES, InitAction.CREATED),
        ".env.example": InitAction.CREATED,
        "my_agent/__init__.py": InitAction.CREATED,
        "my_agent/main.py": InitAction.CREATED,
        ".gitignore": InitAction.CREATED,
        ".pre-commit-config.yaml": InitAction.CREATED,
    }
    assert not (project / ".env").exists()
    result = load_project(project, LoadOptions(environ={}, dotenv=False))
    assert result.issues == ()
    assert result.project is not None
    assert result.project.manifest.project == "support-bot"


def test_example_files_point_to_generated_schemas(tmp_path: Path) -> None:
    init_project(tmp_path)
    for relative in EXAMPLES:
        first = (tmp_path / relative).read_text(encoding="utf-8").splitlines()[0]
        match = re.fullmatch(r"# yaml-language-server: \$schema=(.+)", first)
        assert match, relative
        schema = (tmp_path / relative).parent / match.group(1)
        assert schema.resolve().is_file(), relative
        assert schema.resolve().parent == (tmp_path / SCHEMAS_DIR).resolve()


def test_second_run_changes_nothing(tmp_path: Path) -> None:
    init_project(tmp_path)
    before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    actions = _actions(tmp_path)
    assert set(actions.values()) == {InitAction.KEPT, InitAction.UNCHANGED}
    assert {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()} == before


def test_existing_files_are_kept_or_overwritten_with_force(tmp_path: Path) -> None:
    (tmp_path / "agenttrust.yaml").write_text("mine\n", encoding="utf-8")
    (tmp_path / ".env").write_text("API_KEY=keep\n", encoding="utf-8")
    (tmp_path / ".gitignore").write_text("dist/\n", encoding="utf-8")
    assert _actions(tmp_path)["agenttrust.yaml"] is InitAction.KEPT
    assert (tmp_path / "agenttrust.yaml").read_text(encoding="utf-8") == "mine\n"
    forced = _actions(tmp_path, force=True)
    assert forced["agenttrust.yaml"] is InitAction.OVERWRITTEN
    assert forced[".gitignore"] is InitAction.UNCHANGED  # completed by the first run
    assert (tmp_path / ".env").read_text(encoding="utf-8") == "API_KEY=keep\n"
    assert (tmp_path / ".gitignore").read_text(encoding="utf-8").startswith("dist/\n")


def test_unusable_precommit_config_is_reported_and_left_alone(tmp_path: Path) -> None:
    (tmp_path / ".pre-commit-config.yaml").write_text("repos: oops\n", encoding="utf-8")
    result = init_project(tmp_path)
    (step,) = [s for s in result.steps if s.path == ".pre-commit-config.yaml"]
    assert (step.action, step.reason) == (InitAction.INVALID, "'repos' is not a list")
    assert not result.scanner_configured
    assert (tmp_path / ".pre-commit-config.yaml").read_text(encoding="utf-8") == "repos: oops\n"


def test_existing_precommit_config_is_completed(tmp_path: Path) -> None:
    (tmp_path / ".pre-commit-config.yaml").write_text("repos: []\n", encoding="utf-8")
    assert _actions(tmp_path)[".pre-commit-config.yaml"] is InitAction.UPDATED
