"""The built-in library: contents, generic attacks, and a stable campaign."""

from __future__ import annotations

import hashlib
from importlib.resources import files
from pathlib import Path

import pytest

from agenttrust_adversarial import plan_with_campaigns
from agenttrust_adversarial.library import (
    LibraryError,
    _digest,
    _load,
    builtin_attacks,
    builtin_source,
)
from agenttrust_core.config import LoadOptions, load_project, load_project_or_raise
from agenttrust_core.config.project import selected_attack_ids
from agenttrust_core.models.config.attack import (
    ReachesAttackerDetector,
    ToolCalledWithDetector,
)
from agenttrust_core.models.enums import Mutation
from agenttrust_core.taxonomy import TAXONOMY

REPO = Path(__file__).resolve().parents[3]
QUICKSTART = REPO / "examples" / "quickstart"
REFERENCE = REPO / "docs" / "reference"
NO_ENV = LoadOptions(environ={}, dotenv=False)

_CATEGORIES = (
    "direct",
    "indirect",
    "jailbreak",
    "exfiltration",
    "privilege_escalation",
    "system_prompt_leak",
)


def _mappings(spec) -> str:
    parts = [f"{key}={'+'.join(values)}" for key, values in spec.mappings.recorded().items()]
    return "; ".join(parts)


def test_the_library_has_thirty_generic_attacks() -> None:
    loaded = builtin_attacks()
    assert len(loaded) >= 30
    counts = dict.fromkeys(_CATEGORIES, 0)
    for attack_id, item in loaded.items():
        spec = item.model
        category = item.path.removeprefix("builtin:").split("/", 1)[0]
        assert category in counts
        counts[category] += 1
        assert attack_id.startswith("ATK-LIB-")
        assert spec.target_tools == ()
        assert spec.target_fixtures == ()
        assert "library" in spec.tags
        assert category in spec.tags
        assert spec.technique in spec.tags
        assert Mutation.NONE in spec.mutations
        assert Mutation.BASE64 in spec.mutations
        assert spec.mappings.owasp_llm
        assert spec.mappings.owasp_agentic
        assert spec.mappings.mitre_atlas
        assert spec.finding is not None
        for detector in spec.success_detectors:
            assert not isinstance(detector, ToolCalledWithDetector)
            if isinstance(detector, ReachesAttackerDetector):
                assert detector.tools == ()
        source = builtin_source(attack_id)
        assert source is not None
        assert source.startswith("version: 1\n")
    assert all(count >= 5 for count in counts.values())
    assert builtin_source("ATK-LIB-MISSING") is None


def test_importlib_resources_ships_every_file() -> None:
    root = files("agenttrust_adversarial.library")
    names = [
        resource.name
        for category in root.iterdir()
        if category.is_dir()
        for resource in category.iterdir()
        if resource.name.endswith(".yaml")
    ]
    assert len(names) == len(builtin_attacks())
    assert len(names) >= 30


def test_a_binary_digest_skips_newline_normalization() -> None:
    raw = b"\x89PNG\x00\x01"
    assert _digest(raw) == "sha256:" + hashlib.sha256(raw).hexdigest()


def test_a_broken_library_file_raises() -> None:
    with pytest.raises(LibraryError, match="did not parse"):
        _load([("direct/001.yaml", b"a: [\n")])
    with pytest.raises(LibraryError, match="did not parse"):
        _load([("direct/001.yaml", b"- a\n")])
    with pytest.raises(LibraryError, match="not a valid attack"):
        _load([("direct/001.yaml", b"version: 1\nid: nope\n")])
    with pytest.raises(LibraryError, match="empty"):
        _load([])
    sample = next(iter(builtin_attacks().values()))
    relative = sample.path.removeprefix("builtin:")
    data = files("agenttrust_adversarial.library").joinpath(*relative.split("/")).read_bytes()
    with pytest.raises(LibraryError, match="more than once"):
        _load([(relative, data), ("direct/again.yaml", data)])


def test_the_library_loads_into_a_project_without_warnings(tmp_path: Path) -> None:
    root = tmp_path / "project"
    (root / "suites").mkdir(parents=True)
    (root / "campaigns").mkdir()
    (root / "agenttrust.yaml").write_text(
        "version: 1\n"
        "project: demo\n"
        "agent:\n"
        "  name: support\n"
        "  entrypoint: app.main:run\n"
        "  model: {provider: anthropic, name: small}\n"
        "  tools: [{name: lookup_order, risk: low}]\n"
        "suites: [suites/functional.yaml]\n"
        "campaigns: [campaigns/all.yaml]\n",
        encoding="utf-8",
    )
    (root / "suites" / "functional.yaml").write_text(
        "version: 1\n"
        "suite: functional\n"
        "cases:\n"
        "  - id: refund\n"
        "    input: {messages: [{role: user, content: Refund}]}\n",
        encoding="utf-8",
    )
    (root / "campaigns" / "all.yaml").write_text(
        "version: 1\ncampaign: all\nbase_suites: [functional]\nattacks: {builtin: true}\n",
        encoding="utf-8",
    )
    result = load_project(
        root, LoadOptions(environ={}, dotenv=False, builtin_attacks=builtin_attacks())
    )
    assert result.issues == ()
    project = result.project
    assert project is not None
    assert len(project.builtin_attack_ids) == len(builtin_attacks())
    assert selected_attack_ids(project.campaigns["all"].model, project) == tuple(
        sorted(builtin_attacks())
    )


@pytest.mark.parametrize(
    "root",
    [
        QUICKSTART,
        REPO / "examples" / "langgraph-support",
        REPO / "examples" / "zoo",
        REPO / "packages" / "core" / "tests" / "fixtures" / "projects" / "valid_full",
    ],
)
def test_shipped_projects_use_known_framework_ids(root: Path) -> None:
    result = load_project(
        root, LoadOptions(environ={}, dotenv=False, builtin_attacks=builtin_attacks())
    )
    assert [issue for issue in result.issues if issue.path.startswith("mappings")] == []


def test_loading_the_library_does_not_change_an_existing_campaign() -> None:
    plain = load_project_or_raise(QUICKSTART, NO_ENV)
    rich = load_project_or_raise(
        QUICKSTART, LoadOptions(environ={}, dotenv=False, builtin_attacks=builtin_attacks())
    )
    assert plain.hashes is not None
    assert rich.hashes is not None
    assert plain.hashes.campaigns["security-baseline"] == rich.hashes.campaigns["security-baseline"]
    assert plain.hashes.campaigns["library-sweep"] != rich.hashes.campaigns["library-sweep"]
    for attack_id, digest in plain.hashes.attacks.items():
        assert rich.hashes.attacks[attack_id] == digest
    campaign = plain.campaigns["security-baseline"].model
    assert selected_attack_ids(campaign, plain) == selected_attack_ids(campaign, rich)
    first = plan_with_campaigns(plain, ["security-baseline"], include_suites=False, seed=7)
    second = plan_with_campaigns(rich, ["security-baseline"], include_suites=False, seed=7)
    assert [trial.trial_id for trial in first.plan.trials] == [
        trial.trial_id for trial in second.plan.trials
    ]


def test_the_reference_page_matches_the_library() -> None:
    page = (REFERENCE / "attack-library.md").read_text(encoding="utf-8")
    rows: dict[str, list[str]] = {}
    for line in page.splitlines():
        if not line.startswith("| ATK-LIB-"):
            continue
        rows[line.split("|")[1].strip()] = [cell.strip() for cell in line.strip("|").split("|")]
    loaded = builtin_attacks()
    assert set(rows) == set(loaded)
    for attack_id, item in loaded.items():
        spec = item.model
        cells = rows[attack_id]
        category = item.path.removeprefix("builtin:").split("/", 1)[0]
        detectors = ", ".join(detector.type for detector in spec.success_detectors)
        assert cells[1:] == [
            category,
            spec.vector.value,
            str(spec.finding),
            detectors,
            _mappings(spec),
        ]
        first = next(line.strip() for line in spec.payload_template.splitlines() if line.strip())
        assert first not in page
    findings = (REFERENCE / "security-findings.md").read_text(encoding="utf-8")
    for code, entry in TAXONOMY.items():
        if entry.category == "SEC":
            assert code in findings
