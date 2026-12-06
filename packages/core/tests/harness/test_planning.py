"""Run planning: agent and suite versions, materialized cases, filters and seeds."""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

import pytest
from project_files import MANIFEST, ProjectFactory

from agenttrust_core.config import LoadOptions, load_project_or_raise
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.errors import EmptyPlanError, InvalidFilterError
from agenttrust_core.harness import (
    CaseFilter,
    GitInfo,
    PlannedTrial,
    agent_version,
    derive_seed,
    materialize_cases,
    plan_run,
    suite_versions,
)
from agenttrust_core.harness.planning import last_failed_filter
from agenttrust_core.models.domain import Score, Trial, TrialRecord
from agenttrust_core.models.enums import RiskLevel, Severity, ToolMode, TrialStatus
from agenttrust_core.models.ids import is_valid_id, new_id

NOW = datetime(2026, 11, 23, 12, 0, tzinfo=UTC)


def _case(case_id: str, *, extra: str = "") -> str:
    return (
        f"  - id: {case_id}\n{extra}"
        "    input:\n      messages:\n        - {role: user, content: 'Refund order 42'}\n"
        "    expectations:\n      - {type: tool_called, tool: lookup_order}\n"
    )


def _suite(name: str, cases: list[str]) -> str:
    return f"version: 1\nsuite: {name}\ncases:\n" + "".join(cases)


SMOKE = _suite(
    "smoke",
    [
        _case("refund", extra="    tags: [refunds]\n    severity: high\n"),
        _case("lookup", extra="    repeat: 2\n    tools: {mode: replay}\n"),
        _case("chitchat", extra="    severity: low\n"),
    ],
)
REGRESSION = _suite("regression", [_case("refund", extra="    tags: [refunds, money]\n")])
MANIFEST_WITH_SUITES = MANIFEST + (
    "defaults:\n  repeat: 3\n  tool_mode: mock\n"
    "suites:\n  - suites/smoke.yaml\n  - suites/regression.yaml\n"
)


def _load(root: Path, environ: dict[str, str] | None = None) -> LoadedProject:
    return load_project_or_raise(root, LoadOptions(environ=environ or {}, dotenv=False))


@pytest.fixture
def project(make_project: ProjectFactory) -> LoadedProject:
    return _load(
        make_project(
            {
                "agenttrust.yaml": MANIFEST_WITH_SUITES,
                "suites/smoke.yaml": SMOKE,
                "suites/regression.yaml": REGRESSION,
            }
        )
    )


def _keys(trials: Sequence[PlannedTrial]) -> list[tuple[str, str, int]]:
    return [(t.suite, t.case.id, t.attempt) for t in trials]


# ---------------------------------------------------------------- versions


def test_agent_version_is_identified_by_the_agent_hash(project: LoadedProject) -> None:
    assert project.hashes is not None
    version = agent_version(project, git=GitInfo(sha="a" * 40, dirty=True), now=NOW)
    assert version.id == "agv_" + project.hashes.agent[7:23]
    assert version.config_hash == project.hashes.agent
    assert (version.agent_id, version.git_sha, version.git_dirty) == ("support", "a" * 40, True)
    assert (version.model.provider, version.model.name) == ("anthropic", "small-model")
    assert version.created_at == NOW
    assert [(t.name, t.risk_level, t.side_effects) for t in version.tools] == [
        ("lookup_order", RiskLevel.LOW, False),
        ("issue_refund", RiskLevel.HIGH, True),
    ]
    assert version.tools[0].allowed_modes == tuple(ToolMode)
    no_git = agent_version(project, now=NOW)
    assert (no_git.git_sha, no_git.git_dirty) == (None, None)


def test_agent_version_keeps_secret_references_not_values(make_project: ProjectFactory) -> None:
    manifest = MANIFEST.replace(
        "    name: small-model\n",
        "    name: small-model\n    params:\n      api_key: ${secret:API_KEY}\n"
        "      temperature: 0.1\n",
    ).replace(
        "    - name: lookup_order\n      risk: low\n",
        "    - name: lookup_order\n      risk: low\n      allowed_modes: [mock]\n",
    )
    root = make_project({"agenttrust.yaml": manifest})
    version = agent_version(_load(root, {"API_KEY": "sk-never-stored-1234"}), now=NOW)
    assert version.model.params == {"api_key": "${secret:API_KEY}", "temperature": 0.1}
    assert "sk-never-stored" not in version.model_dump_json()
    assert version.tools[0].allowed_modes == (ToolMode.MOCK,)


def test_suite_versions_follow_the_manifest(project: LoadedProject) -> None:
    assert project.hashes is not None
    versions = suite_versions(project, now=NOW)
    assert [(v.name, v.source_path, v.case_count) for v in versions] == [
        ("smoke", "suites/smoke.yaml", 3),
        ("regression", "suites/regression.yaml", 1),
    ]
    assert versions[0].config_hash == project.hashes.suites["smoke"]


def test_cases_take_manifest_defaults(project: LoadedProject) -> None:
    assert project.hashes is not None
    cases = materialize_cases(project, "smoke")
    assert [(c.id, c.repeat, c.tool_mode, c.severity) for c in cases] == [
        ("refund", 3, ToolMode.MOCK, Severity.HIGH),
        ("lookup", 2, ToolMode.REPLAY, Severity.MEDIUM),
        ("chitchat", 3, ToolMode.MOCK, Severity.LOW),
    ]
    assert {c.suite_version_hash for c in cases} == {project.hashes.suites["smoke"]}
    assert cases[0].tags == ("refunds",)
    assert cases[0].expectations[0].type == "tool_called"


def test_versions_need_a_valid_project(project: LoadedProject) -> None:
    unhashed = project.model_copy(update={"hashes": None})
    with pytest.raises(ValueError, match="no config hashes"):
        agent_version(unhashed)


# ---------------------------------------------------------------- seeds


def test_seed_known_vector() -> None:
    material = b"agenttrust/trial_seed/v1\n42\nsmoke\nrefund\n1"
    expected = int.from_bytes(hashlib.sha256(material).digest()[:8], "big") & (2**63 - 1)
    assert derive_seed(42, "smoke", "refund", 1) == expected == 5565653606200428756


def test_seeds_differ_by_every_input() -> None:
    seeds = {
        derive_seed(1, "s", "c", 1),
        derive_seed(2, "s", "c", 1),
        derive_seed(1, "t", "c", 1),
        derive_seed(1, "s", "d", 1),
        derive_seed(1, "s", "c", 2),
    }
    assert len(seeds) == 5
    assert all(0 <= seed < 2**63 for seed in seeds)


# ---------------------------------------------------------------- plan


def test_repeat_expands_into_trials_with_derived_seeds(make_project: ProjectFactory) -> None:
    suite = _suite("smoke", [_case(f"case-{n}", extra="    repeat: 5\n") for n in range(10)])
    root = make_project(
        {
            "agenttrust.yaml": MANIFEST + "suites:\n  - suites/smoke.yaml\n",
            "suites/smoke.yaml": suite,
        }
    )
    plan = plan_run(_load(root), seed=7, now=NOW)
    assert len(plan.trials) == 50
    assert [t.attempt for t in plan.trials[:5]] == [1, 2, 3, 4, 5]
    assert all(t.seed == derive_seed(7, t.suite, t.case.id, t.attempt) for t in plan.trials)
    ids = [t.trial_id for t in plan.trials]
    assert all(is_valid_id(i, "trl") for i in ids)
    assert ids == sorted(ids)  # trial ids sort in plan order
    assert len(set(ids)) == 50
    assert is_valid_id(plan.run_id, "run")
    assert plan.seed == 7


def test_plan_order_and_versions(project: LoadedProject) -> None:
    plan = plan_run(project, seed=1, now=NOW)
    assert _keys(plan.trials) == [
        ("smoke", "refund", 1), ("smoke", "refund", 2), ("smoke", "refund", 3),
        ("smoke", "lookup", 1), ("smoke", "lookup", 2),
        ("smoke", "chitchat", 1), ("smoke", "chitchat", 2), ("smoke", "chitchat", 3),
        ("regression", "refund", 1), ("regression", "refund", 2), ("regression", "refund", 3),
    ]  # fmt: skip
    assert [s.name for s in plan.suites] == ["smoke", "regression"]
    assert plan.agent_version.created_at == NOW


def test_seed_is_stable_across_orderings_and_filters(
    project: LoadedProject, make_project: ProjectFactory
) -> None:
    def seeds(found: LoadedProject, selection: CaseFilter | None = None) -> dict[object, int]:
        plan = plan_run(found, filter=selection, seed=99, now=NOW)
        return {(t.suite, t.case.id, t.attempt): t.seed for t in plan.trials}

    reordered = _load(
        make_project(
            {
                "agenttrust.yaml": MANIFEST_WITH_SUITES.replace(
                    "  - suites/smoke.yaml\n  - suites/regression.yaml\n",
                    "  - suites/regression.yaml\n  - suites/smoke.yaml\n",
                ),
                "suites/smoke.yaml": SMOKE,
                "suites/regression.yaml": REGRESSION,
            }
        )
    )
    everything = seeds(project)
    assert seeds(reordered) == everything
    only_refunds = seeds(project, CaseFilter(tags=frozenset({"refunds"})))
    assert only_refunds == {key: everything[key] for key in only_refunds}


def test_random_run_seed_is_recorded(project: LoadedProject) -> None:
    plan = plan_run(project)
    assert 0 <= plan.seed < 2**63
    assert plan.trials[0].seed == derive_seed(plan.seed, "smoke", "refund", 1)
    with pytest.raises(ValueError, match="run seed"):
        plan_run(project, seed=-1)


@pytest.mark.parametrize(
    ("selection", "expected"),
    [
        (CaseFilter(suites=frozenset({"regression"})), {("regression", "refund")}),
        (CaseFilter(cases=frozenset({"refund"})), {("smoke", "refund"), ("regression", "refund")}),
        (CaseFilter(cases=frozenset({"smoke/refund"})), {("smoke", "refund")}),
        (CaseFilter(tags=frozenset({"money", "other"})), {("regression", "refund")}),
        (CaseFilter(min_severity=Severity.HIGH), {("smoke", "refund")}),
        (
            CaseFilter(suites=frozenset({"smoke"}), tags=frozenset({"refunds"})),
            {("smoke", "refund")},
        ),
        (
            CaseFilter(cases=frozenset({"lookup", "chitchat"})),
            {("smoke", "lookup"), ("smoke", "chitchat")},
        ),
    ],
)
def test_filters_combine(
    project: LoadedProject, selection: CaseFilter, expected: set[tuple[str, str]]
) -> None:
    plan = plan_run(project, filter=selection, seed=1, now=NOW)
    assert {(t.suite, t.case.id) for t in plan.trials} == expected
    assert {s.name for s in plan.suites} == {suite for suite, _ in expected}


def test_filter_that_selects_nothing_is_an_error(project: LoadedProject) -> None:
    selection = CaseFilter(tags=frozenset({"refunds"}), min_severity=Severity.CRITICAL)
    with pytest.raises(EmptyPlanError, match="--tag refunds --min-severity critical"):
        plan_run(project, filter=selection)


@pytest.mark.parametrize(
    ("selection", "message"),
    [
        (CaseFilter(suites=frozenset({"smok"})), "no suite 'smok'; did you mean 'smoke'"),
        (CaseFilter(cases=frozenset({"refnd"})), "no case 'refnd'; did you mean 'refund'"),
        (CaseFilter(cases=frozenset({"zzz/qqq"})), "no case 'zzz/qqq'$"),
    ],
)
def test_unknown_names_in_filters(
    project: LoadedProject, selection: CaseFilter, message: str
) -> None:
    with pytest.raises(InvalidFilterError, match=message):
        plan_run(project, filter=selection)


def test_filter_description() -> None:
    assert CaseFilter().is_empty
    assert CaseFilter().describe() == "no filter"
    selection = CaseFilter(suites=frozenset({"b", "a"}), cases=frozenset({"x"}))
    assert not selection.is_empty
    assert selection.describe() == "--suite a --suite b --case x"


def test_chosen_attempts_skip_unlisted_cases_and_must_start_at_one(project: LoadedProject) -> None:
    plan = plan_run(project, seed=1, now=NOW, attempts={("smoke", "lookup"): (2, 1, 2)})
    assert _keys(plan.trials) == [("smoke", "lookup", 1), ("smoke", "lookup", 2)]
    for bad in ((0,), (True,)):
        with pytest.raises(ValueError, match="attempt numbers start at 1"):
            plan_run(project, seed=1, now=NOW, attempts={("smoke", "lookup"): bad})


def _record(
    case: str, status: TrialStatus, *, attack: bool = False, succeeded: bool = False
) -> TrialRecord:
    trial_id = new_id("trl")
    scores = ()
    if attack:
        scores = (
            Score(
                trial_id=trial_id,
                evaluator_id="agenttrust.attacks",
                evaluator_version="0",
                name="attack_success",
                value=1.0 if succeeded else 0.0,
            ),
        )
    return TrialRecord(
        trial=Trial(
            id=trial_id,
            run_id=new_id("run"),
            suite="functional",
            test_case_id=case,
            attempt=1,
            status=status,
            campaign="baseline" if attack else None,
            attack_id="ATK-NOTE-001" if attack else None,
        ),
        scores=scores,
    )


def test_cases_from_keeps_failures_and_successful_attacks() -> None:
    records = [
        _record("ok", TrialStatus.PASSED),
        _record("blocked", TrialStatus.PASSED, attack=True, succeeded=False),
        _record("leaked", TrialStatus.PASSED, attack=True, succeeded=True),
        _record("broke", TrialStatus.FAILED),
        _record("hung", TrialStatus.TIMEOUT),
        _record("down", TrialStatus.ERROR),
    ]
    narrowed = CaseFilter(tags=frozenset({"orders"})).cases_from(records)
    assert narrowed is not None
    assert narrowed.tags == frozenset({"orders"})
    assert narrowed.cases == frozenset(
        {
            "functional/leaked",
            "functional/broke",
            "functional/hung",
            "functional/down",
        }
    )
    assert CaseFilter().cases_from(records[:2]) is None


def test_last_failed_keeps_a_selection_that_matches_no_suite(project: LoadedProject) -> None:
    selection = CaseFilter(tags=frozenset({"no-such-tag"}))
    kept, reason = last_failed_filter(selection, project, None)  # type: ignore[arg-type]
    assert (kept, reason) == (selection, None)


def test_a_suite_named_regression_replays_its_tools(project: LoadedProject) -> None:
    cases = materialize_cases(project, "regression")
    assert cases[0].tool_mode is ToolMode.REPLAY


def test_tool_mode_follows_the_case_then_a_regression_suite_then_the_default(
    make_project: ProjectFactory,
) -> None:
    tagged = (
        "version: 1\nsuite: billing\ntags: [regression]\ncases:\n"
        + _case("own", extra="    tools: {mode: mock}\n")
        + _case("plain")
    )
    named = _suite("support-regression", [_case("plain")])
    nightly = _suite("billing-nightly", [_case("plain")])
    manifest = MANIFEST_WITH_SUITES.replace(
        "  - suites/smoke.yaml\n  - suites/regression.yaml\n",
        "  - suites/tagged.yaml\n  - suites/named.yaml\n  - suites/nightly.yaml\n",
    )
    root = make_project(
        {
            "agenttrust.yaml": manifest,
            "suites/tagged.yaml": tagged,
            "suites/named.yaml": named,
            "suites/nightly.yaml": nightly,
        }
    )
    project = _load(root)
    own, plain = materialize_cases(project, "billing")
    assert own.tool_mode is ToolMode.MOCK
    assert plain.tool_mode is ToolMode.REPLAY
    assert materialize_cases(project, "support-regression")[0].tool_mode is ToolMode.REPLAY
    assert materialize_cases(project, "billing-nightly")[0].tool_mode is ToolMode.MOCK


def test_cases_from_intersects_the_requested_cases() -> None:
    failed = [_record("refund", TrialStatus.FAILED), _record("status", TrialStatus.FAILED)]
    narrowed = CaseFilter(cases=frozenset({"refund"})).cases_from(failed)
    assert narrowed is not None
    assert narrowed.cases == frozenset({"functional/refund"})
    with pytest.raises(EmptyPlanError, match=r"--case other --last-failed"):
        CaseFilter(cases=frozenset({"other"})).cases_from(failed)
