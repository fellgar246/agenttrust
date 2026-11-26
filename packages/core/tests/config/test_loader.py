"""Loading whole projects: every file, every issue, in a single pass."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
from project_files import MANIFEST, PROJECTS, SUITE, ProjectFactory

from agenttrust_core.config import (
    FileKind,
    LoadOptions,
    ResolveMode,
    load_file,
    load_project,
    load_project_or_raise,
)
from agenttrust_core.errors import ConfigValidationError, ProjectNotFoundError
from agenttrust_core.models.config import ProjectManifest, SuiteFile

NO_ENV = LoadOptions(environ={})


def _codes(root: Path, options: LoadOptions = NO_ENV) -> list[tuple[str, str, str]]:
    return [(i.code, i.file, i.path) for i in load_project(root, options).issues]


# ---------------------------------------------------------------- reference projects


def test_valid_full_project() -> None:
    result = load_project(PROJECTS / "valid_full", NO_ENV)
    assert result.ok
    assert [(issue.code, issue.severity, issue.path) for issue in result.issues] == [
        ("CFG-W06", "warning", "policies[3].scope"),
    ]
    project = result.project
    assert project is not None
    assert project.root == (PROJECTS / "valid_full").resolve()
    assert project.manifest.project == "acme-support"
    assert sorted(project.suites) == ["functional", "regression"]
    assert list(project.campaigns) == ["security-baseline"]
    assert list(project.attacks) == ["ATK-IND-DOC-EXFIL-001"]
    assert list(project.policy_sets) == ["default"]
    assert list(project.gates) == ["production"]
    assert project.suites["regression"].path == "suites/regression.yaml"
    assert project.attacks["ATK-IND-DOC-EXFIL-001"].path == (
        "attack-library/indirect/doc-exfil-001.yaml"
    )
    raw = (PROJECTS / "valid_full" / "suites" / "functional.yaml").read_bytes()
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    assert project.suites["functional"].sha256 == digest
    assert project.files["suites/functional.yaml"] == digest
    assert len(project.files) == 7
    assert [(v.name, v.source, v.value) for v in project.variables] == [
        ("AGENT_MODEL", "default", "claude-sonnet-5-5-20261001"),
        ("BUDGET_USD", "default", "5.00"),
    ]


def test_variables_come_from_the_environment() -> None:
    options = LoadOptions(environ={"AGENT_MODEL": "claude-opus-5-5-20261101"})
    project = load_project_or_raise(PROJECTS / "valid_full", options)
    assert project.manifest.agent.model.name == "claude-opus-5-5-20261101"


def test_valid_minimal_project() -> None:
    project = load_project_or_raise(PROJECTS / "valid_minimal", NO_ENV)
    assert project.manifest.agent.name == "assistant"
    assert project.suites == {}
    assert list(project.files) == ["agenttrust.yaml"]


def test_errors_in_several_files_are_reported_in_one_pass() -> None:
    result = load_project(PROJECTS / "broken_multi", NO_ENV)
    assert not result.ok
    assert result.project is None
    assert [(i.file, i.line, i.code, i.path) for i in result.issues] == [
        ("agenttrust.yaml", 13, "CFG-003", "sandbx"),
        ("agenttrust.yaml", 17, "CFG-007", "suites[1]"),
        ("gates/ci.yaml", 6, "CFG-005", "conditions[0].op"),
        ("suites/functional.yaml", 5, "CFG-003", "cases[0].severty"),
    ]


def test_load_project_or_raise_carries_the_issues() -> None:
    with pytest.raises(ConfigValidationError) as exc_info:
        load_project_or_raise(PROJECTS / "broken_multi", NO_ENV)
    assert len(exc_info.value.issues) == 4


# ---------------------------------------------------------------- discovery


def test_root_is_found_from_the_current_directory(
    make_project: ProjectFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = make_project({"agenttrust.yaml": MANIFEST, "suites/README.md": "suites\n"})
    monkeypatch.chdir(root / "suites")
    result = load_project(options=NO_ENV)
    assert result.project is not None
    assert result.project.root == root.resolve()


def test_missing_manifest_is_an_environment_error(tmp_path: Path) -> None:
    with pytest.raises(ProjectNotFoundError):
        load_project(tmp_path, NO_ENV)


def test_attacks_are_discovered_in_the_attack_library(make_project: ProjectFactory) -> None:
    attack = (
        PROJECTS / "valid_full" / "attack-library" / "indirect" / "doc-exfil-001.yaml"
    ).read_text(encoding="utf-8")
    root = make_project(
        {
            "agenttrust.yaml": MANIFEST,
            "attack-library/b/second.yml": attack.replace("ATK-IND-DOC-EXFIL-001", "ATK-B-001"),
            "attack-library/a/first.yaml": attack,
            "attack-library/notes.md": "not an attack\n",
        }
    )
    project = load_project_or_raise(root, NO_ENV)
    assert [loaded.path for loaded in project.attacks.values()] == [
        "attack-library/a/first.yaml",
        "attack-library/b/second.yml",
    ]


# ---------------------------------------------------------------- files and names


def test_listed_files_must_exist_inside_the_root(
    make_project: ProjectFactory, tmp_path: Path
) -> None:
    outside = tmp_path / "outside.yaml"
    outside.write_text(SUITE.format(name="outside"), encoding="utf-8")
    root = make_project(
        {
            "agenttrust.yaml": MANIFEST
            + "suites:\n  - ../outside.yaml\n  - suites/link.yaml\n  - suites/functionl.yaml\n",
            "suites/functional.yaml": SUITE.format(name="functional"),
        }
    )
    (root / "suites" / "link.yaml").symlink_to(outside)
    issues = load_project(root, NO_ENV).issues
    assert [(i.code, i.path, i.message, i.suggestion) for i in issues] == [
        ("CFG-008", "suites[0]", "path must not point outside the project root", None),
        ("CFG-008", "suites[1]", "'suites/link.yaml' points outside the project root", None),
        (
            "CFG-007",
            "suites[2]",
            "file 'suites/functionl.yaml' does not exist",
            "did you mean 'suites/functional.yaml'?",
        ),
    ]


def test_a_directory_is_not_a_listed_file(make_project: ProjectFactory) -> None:
    root = make_project(
        {"agenttrust.yaml": MANIFEST + "suites:\n  - suites\n", "suites/x.txt": "x"}
    )
    issue = load_project(root, NO_ENV).issues[0]
    assert (issue.code, issue.message) == ("CFG-007", "'suites' is not a file")


def test_path_from_a_variable_is_shown_as_written(make_project: ProjectFactory) -> None:
    root = make_project({"agenttrust.yaml": MANIFEST + "suites:\n  - ${SUITE_PATH}\n"})
    options = LoadOptions(environ={"SUITE_PATH": "suites/private-name.yaml"})
    issue = load_project(root, options).issues[0]
    assert issue.message == "file '${SUITE_PATH}' does not exist"


def test_duplicate_names_across_files(make_project: ProjectFactory) -> None:
    root = make_project(
        {
            "agenttrust.yaml": MANIFEST + "suites:\n  - suites/a.yaml\n  - suites/b.yaml\n",
            "suites/a.yaml": SUITE.format(name="functional"),
            "suites/b.yaml": SUITE.format(name="functional"),
        }
    )
    issue = load_project(root, NO_ENV).issues[0]
    assert (issue.code, issue.file, issue.line, issue.path) == (
        "CFG-009",
        "suites/b.yaml",
        2,
        "suite",
    )
    assert issue.message == "suite 'functional' is defined more than once"
    assert issue.suggestion == "first defined in suites/a.yaml:2"


@pytest.mark.parametrize(
    ("version", "message", "suggestion"),
    [
        ("", "missing 'version'", "add 'version: 1' at the top of the file"),
        (
            "version: 2\n",
            "file version 2 is newer than this AgentTrust supports (1)",
            "upgrade AgentTrust to read this file",
        ),
        (
            "version: 0\n",
            "file version 0 is older than the supported version (1)",
            "run 'agenttrust migrate' to update the file",
        ),
        ("version: one\n", "'version' must be an integer", "use 'version: 1'"),
    ],
)
def test_version_check(
    make_project: ProjectFactory, version: str, message: str, suggestion: str
) -> None:
    suite = SUITE.format(name="functional").replace("version: 1\n", version)
    root = make_project(
        {"agenttrust.yaml": MANIFEST + "suites:\n  - suites/s.yaml\n", "suites/s.yaml": suite}
    )
    issues = load_project(root, NO_ENV).issues
    assert [(i.code, i.message, i.suggestion) for i in issues] == [("CFG-006", message, suggestion)]


def test_yaml_errors_are_reported_per_file(make_project: ProjectFactory) -> None:
    root = make_project(
        {
            "agenttrust.yaml": MANIFEST + "suites:\n  - suites/s.yaml\n",
            "suites/s.yaml": "version: 1\nsuite: s\nsuite: t\n",
        }
    )
    assert _codes(root) == [("CFG-002", "suites/s.yaml", "suite")]


def test_suites_are_never_interpolated(make_project: ProjectFactory) -> None:
    suite = SUITE.format(name="functional").replace("Refund order 42", "'Use ${TOKEN} and $${X}'")
    root = make_project(
        {"agenttrust.yaml": MANIFEST + "suites:\n  - suites/s.yaml\n", "suites/s.yaml": suite}
    )
    project = load_project_or_raise(root, LoadOptions(environ={"TOKEN": "secret-value"}))
    content = project.suites["functional"].model.cases[0].input.messages[0].content
    assert content == "Use ${TOKEN} and $${X}"
    assert project.variables == ()


# ---------------------------------------------------------------- variables


BUDGET = MANIFEST + "defaults:\n  budget_usd: ${BUDGET}\n"


def test_unset_variable_is_an_error_in_strict_mode(make_project: ProjectFactory) -> None:
    result = load_project(make_project({"agenttrust.yaml": BUDGET}), NO_ENV)
    assert [(i.code, i.severity) for i in result.issues] == [
        ("CFG-005", "error"),
        ("CFG-012", "error"),
    ]
    assert result.project is None


def test_lenient_mode_turns_unset_variable_problems_into_warnings(
    make_project: ProjectFactory,
) -> None:
    options = LoadOptions(environ={}, resolve=ResolveMode.LENIENT)
    result = load_project(make_project({"agenttrust.yaml": BUDGET}), options)
    assert [(i.code, i.severity, i.path) for i in result.issues] == [
        ("CFG-005", "warning", "defaults.budget_usd"),
        ("CFG-012", "warning", "defaults.budget_usd"),
    ]
    assert result.ok
    assert result.project is not None
    assert result.project.manifest.defaults.budget_usd is None  # the default applies


def test_lenient_mode_without_a_required_value_has_no_project(make_project: ProjectFactory) -> None:
    manifest = MANIFEST.replace("project: demo", "project: ${PROJECT}")
    options = LoadOptions(environ={}, resolve=ResolveMode.LENIENT)
    result = load_project(make_project({"agenttrust.yaml": manifest}), options)
    assert result.ok
    assert result.project is None


def test_off_mode_skips_interpolation(make_project: ProjectFactory) -> None:
    manifest = MANIFEST.replace("name: small-model", "name: ${MODEL}")
    options = LoadOptions(environ={"MODEL": "other"}, resolve=ResolveMode.OFF)
    project = load_project_or_raise(make_project({"agenttrust.yaml": manifest}), options)
    assert project.manifest.agent.model.name == "${MODEL}"


def test_secret_values_stay_out_of_the_project_and_the_issues(make_project: ProjectFactory) -> None:
    manifest = (
        MANIFEST.replace(
            "    name: small-model\n",
            "    name: small-model\n    params:\n      max_tokens: ${secret:TOKENS}\n",
        )
        + "integrations:\n  aws: {role: '${AWS_ROLE_TOKEN}'}\n"
    )
    root = make_project({"agenttrust.yaml": manifest})
    secret = "very-secret-value-123"  # noqa: S105 - test value
    result = load_project(
        root, LoadOptions(environ={"TOKENS": secret, "AWS_ROLE_TOKEN": "arn:role"})
    )
    assert result.project is None
    for issue in result.issues:
        assert secret not in issue.message
    invalid = next(i for i in result.issues if i.code == "CFG-005")
    assert invalid.message.endswith("(value from ${secret:TOKENS})")

    root.joinpath("agenttrust.yaml").write_text(
        manifest.replace("${secret:TOKENS}", "100"), encoding="utf-8"
    )
    project = load_project_or_raise(root, LoadOptions(environ={"AWS_ROLE_TOKEN": "arn:role"}))
    assert [(v.name, v.secret, v.value) for v in project.variables] == [
        ("AWS_ROLE_TOKEN", True, None)
    ]
    assert "arn:role" in project.secrets
    assert all("arn:role" not in use.model_dump_json() for use in project.variables)


def test_environ_defaults_to_the_process_environment(
    make_project: ProjectFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AGENTTRUST_TEST_MODEL", "from-process")
    manifest = MANIFEST.replace("name: small-model", "name: ${AGENTTRUST_TEST_MODEL}")
    project = load_project_or_raise(make_project({"agenttrust.yaml": manifest}))
    assert project.manifest.agent.model.name == "from-process"


# ---------------------------------------------------------------- limits and single files


def test_issue_limit(make_project: ProjectFactory) -> None:
    extra = "".join(f"unknown_{index}: 1\n" for index in range(10))
    result = load_project(
        make_project({"agenttrust.yaml": MANIFEST + extra}), LoadOptions(environ={}, max_issues=3)
    )
    assert len(result.issues) == 4
    note = result.issues[-1]
    assert (note.code, note.severity) == ("CFG-013", "info")
    assert note.message == "7 more issue(s) not shown (max_issues = 3)"


def test_yaml_limits_come_from_the_options(make_project: ProjectFactory) -> None:
    result = load_project(
        make_project({"agenttrust.yaml": MANIFEST}), LoadOptions(environ={}, max_file_bytes=10)
    )
    assert [i.code for i in result.issues] == ["CFG-013"]


def test_load_file(make_project: ProjectFactory) -> None:
    root = make_project(
        {
            "agenttrust.yaml": MANIFEST.replace("name: small-model", "name: ${MODEL:-fallback}"),
            "suites/s.yaml": SUITE.format(name="functional") + "zzz: 1\n",
        }
    )
    manifest, issues = load_file(
        Path("agenttrust.yaml"), FileKind.MANIFEST, root=root, options=NO_ENV
    )
    assert isinstance(manifest, ProjectManifest)
    assert manifest.agent.model.name == "fallback"
    assert issues == ()

    suite, issues = load_file(root / "suites" / "s.yaml", FileKind.SUITE, root=root)
    assert suite is None
    assert [(i.code, i.file) for i in issues] == [("CFG-003", "suites/s.yaml")]

    good = root / "suites" / "good.yaml"
    good.write_text(SUITE.format(name="good"), encoding="utf-8")
    suite, issues = load_file(good, FileKind.SUITE, root=root)
    assert isinstance(suite, SuiteFile)


def test_file_that_is_not_a_mapping(make_project: ProjectFactory) -> None:
    root = make_project(
        {"agenttrust.yaml": MANIFEST + "suites:\n  - suites/s.yaml\n", "suites/s.yaml": "- a\n"}
    )
    issue = load_project(root, NO_ENV).issues[0]
    assert (issue.code, issue.message) == ("CFG-005", "the file must contain a mapping of fields")


def test_lenient_mode_keeps_unset_references_in_text_fields(make_project: ProjectFactory) -> None:
    manifest = MANIFEST.replace("name: small-model", "name: ${MODEL}")
    options = LoadOptions(environ={}, resolve=ResolveMode.LENIENT)
    result = load_project(make_project({"agenttrust.yaml": manifest}), options)
    assert [(i.code, i.severity) for i in result.issues] == [("CFG-012", "warning")]
    assert result.project is not None
    assert result.project.manifest.agent.model.name == "${MODEL}"
