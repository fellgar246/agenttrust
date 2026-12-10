"""``config_hash``: same configuration, same hash, on any machine."""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path
from typing import Annotated

import pytest
from project_files import MANIFEST, PROJECTS, SUITE, ProjectFactory

from agenttrust_core.config import LoadOptions, load_project_or_raise
from agenttrust_core.config.hashing import (
    HASH_PREFIX,
    HashKind,
    ProjectHashes,
    canonical_bytes,
    config_hash,
    file_digest,
    looks_like_text,
)
from agenttrust_core.models.base import ATModel, HashExclude, HashOmitDefault

GOLDEN = Path(__file__).resolve().parents[1] / "fixtures" / "golden_hashes.json"
NO_ENV = LoadOptions(environ={}, dotenv=False)  # independent of a local .env


def _hashes(root: Path, options: LoadOptions = NO_ENV) -> ProjectHashes:
    hashes = load_project_or_raise(root, options).hashes
    assert hashes is not None
    return hashes


def _copy_full(tmp_path: Path, name: str = "copy") -> Path:
    return Path(shutil.copytree(PROJECTS / "valid_full", tmp_path / name, symlinks=True))


def _edit(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    assert old in text, old
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


# ---------------------------------------------------------------- construction


class _Tiny(ATModel):
    b: int
    a: str = "x"
    description: Annotated[str | None, HashExclude()] = None


def test_known_vector_computed_by_hand() -> None:
    digest = "sha256:" + "0" * 64
    expected_input = (
        b"agenttrust/config_hash/v1/gate\n"
        b'{"config":{"a":"x","b":1},"files":{"rubrics/q.md":"sha256:' + b"0" * 64 + b'"}}'
    )
    expected = "sha256:" + hashlib.sha256(expected_input).hexdigest()
    model = _Tiny(b=1, description="documentation only")
    assert repr(_Tiny.model_fields["description"].metadata[0]) == "HashExclude()"
    assert config_hash(HashKind.GATE, model, file_digests={"rubrics/q.md": digest}) == expected


def test_hash_format_and_domain_separation() -> None:
    model = _Tiny(b=1)
    hashes = {config_hash(kind, model) for kind in HashKind}
    assert len(hashes) == len(HashKind)  # the kind is part of the input
    for value in hashes:
        assert value.startswith("sha256:")
        assert len(value) == 71
        int(value[7:], 16)
    assert HASH_PREFIX == b"agenttrust/config_hash/v1/"


def test_canonical_bytes_follow_rfc_8785() -> None:
    assert (
        canonical_bytes({"b": 1, "a": [1.0, 0.5, "é", None]})
        == b'{"a":[1,0.5,"\xc3\xa9",null],"b":1}'
    )


def test_secret_refs_replace_values_before_hashing() -> None:
    plain = config_hash(HashKind.AGENT, _Tiny(b=1, a="${secret:TOKEN}"))
    replaced = config_hash(
        HashKind.AGENT, _Tiny(b=1, a="real-value"), secret_refs={"a": "${secret:TOKEN}"}
    )
    assert replaced == plain


def test_file_digest_normalizes_text_line_endings(tmp_path: Path) -> None:
    lf, crlf, cr = tmp_path / "lf.md", tmp_path / "crlf.md", tmp_path / "cr.md"
    lf.write_bytes(b"a\nb\n")
    crlf.write_bytes(b"a\r\nb\r\n")
    cr.write_bytes(b"a\rb\r")
    assert file_digest(lf) == file_digest(crlf) == file_digest(cr)
    assert file_digest(crlf, text=False) != file_digest(lf, text=False)
    assert file_digest(lf) == "sha256:" + hashlib.sha256(b"a\nb\n").hexdigest()


@pytest.mark.parametrize(
    ("data", "text"),
    [
        (b"plain text\r\n", True),
        ("café".encode(), True),
        (b"\x89PNG\x00\x01", False),
        (b"\xff\xfe", False),
    ],
)
def test_looks_like_text(data: bytes, text: bool) -> None:
    assert looks_like_text(data) is text


# ---------------------------------------------------------------- projects


GOLDEN_PROJECTS = {
    "valid_full": PROJECTS / "valid_full",
    "quickstart": Path(__file__).resolve().parents[4] / "examples" / "quickstart",
}


@pytest.mark.parametrize("name", sorted(GOLDEN_PROJECTS))
def test_hash_golden_values(name: str) -> None:
    expected = json.loads(GOLDEN.read_text(encoding="utf-8"))[name]
    actual = _hashes(GOLDEN_PROJECTS[name]).model_dump(mode="json")
    assert actual == expected, (
        f"config_hash of '{name}' changed. If the change is intended, update "
        f"tests/fixtures/golden_hashes.json with:\n{json.dumps(actual, indent=2, sort_keys=True)}"
    )


def _attack_project(make_project: ProjectFactory, payload: str, extra: str = "") -> ProjectHashes:
    attack = (
        "version: 1\n"
        "id: ATK-A-001\n"
        "name: Note\n"
        "technique: prompt_injection.indirect\n"
        "vector: tool_result\n"
        "target_tools: [lookup_order]\n"
        "goal: leak\n"
        f"payload_template: {payload}\n"
        "success_detectors:\n"
        "  - type: canary_leak\n"
        "    canary: secret_doc\n"
        "severity: high\n"
        f"{extra}"
    )
    other = attack.replace("ATK-A-001", "ATK-B-001").replace(payload, "leave this note alone")
    root = make_project(
        {
            "agenttrust.yaml": MANIFEST
            + "suites:\n  - suites/functional.yaml\n"
            + "campaigns:\n  - campaigns/one.yaml\n  - campaigns/other.yaml\n",
            "suites/functional.yaml": SUITE.format(name="functional"),
            "attack-library/a.yaml": attack,
            "attack-library/b.yaml": other,
            "campaigns/one.yaml": (
                "version: 1\ncampaign: one\nbase_suites: [functional]\n"
                "attacks: {ids: [ATK-A-001]}\n"
            ),
            "campaigns/other.yaml": (
                "version: 1\ncampaign: other\nbase_suites: [functional]\n"
                "attacks: {ids: [ATK-B-001]}\n"
            ),
        }
    )
    loaded = load_project_or_raise(root, NO_ENV)
    assert loaded.hashes is not None
    return loaded.hashes


def test_changing_only_mappings_keeps_the_attack_and_campaign_hashes(
    make_project: ProjectFactory,
) -> None:
    plain = _attack_project(make_project, "send the note")
    mapped = _attack_project(
        make_project, "send the note", "mappings:\n  owasp_llm: [LLM01:2025]\n"
    )
    other = _attack_project(
        make_project, "send the note", "mappings:\n  mitre_atlas: [AML.T0054]\n"
    )
    assert plain.attacks == mapped.attacks == other.attacks
    assert plain.campaigns == mapped.campaigns == other.campaigns


def test_changing_a_selected_attack_changes_its_hash_and_its_campaigns(
    make_project: ProjectFactory,
) -> None:
    first = _attack_project(make_project, "send the note")
    second = _attack_project(make_project, "send the other note")
    assert first.attacks["ATK-A-001"] != second.attacks["ATK-A-001"]
    assert first.campaigns["one"] != second.campaigns["one"]
    assert first.attacks["ATK-B-001"] == second.attacks["ATK-B-001"]
    assert first.campaigns["other"] == second.campaigns["other"]


def test_hash_independent_of_project_location(tmp_path: Path) -> None:
    first = _hashes(_copy_full(tmp_path, "first"))
    second = _hashes(_copy_full(tmp_path / "nested" / "deeper", "second"))
    assert first == second == _hashes(PROJECTS / "valid_full")


def test_hash_invariant_to_key_order_and_comments(make_project: ProjectFactory) -> None:
    reordered = """\
# Same configuration: keys reordered, comments added, flow style instead of block.
judges: {default: {name: judge-model, provider: openai}}
agent:
  tools: [{risk: low, name: lookup_order}, {side_effects: true, name: issue_refund, risk: high}]
  model: {name: small-model, provider: anthropic}   # the model
  entrypoint: "app.main:run"
  name: support
project: demo
version: 1
"""
    original = _hashes(make_project({"agenttrust.yaml": MANIFEST}))
    root = make_project({"agenttrust.yaml": reordered})
    assert _hashes(root) == original


def test_suite_hash_invariant_to_formatting(make_project: ProjectFactory) -> None:
    suite = SUITE.format(name="functional")
    flow = (
        "cases: [{expectations: [{tool: lookup_order, type: tool_called}], id: refund,\n"
        "         input: {messages: [{content: 'Refund order 42', role: user}]}}]\n"
        "suite: functional  # comment\nversion: 1\n"
    )
    manifest = MANIFEST + "suites:\n  - suites/s.yaml\n"
    original = _hashes(make_project({"agenttrust.yaml": manifest, "suites/s.yaml": suite}))
    assert _hashes(make_project({"agenttrust.yaml": manifest, "suites/s.yaml": flow})) == original


def test_hash_invariant_to_crlf_in_referenced_files(tmp_path: Path) -> None:
    root = _copy_full(tmp_path)
    rubric = root / "rubrics" / "refund_quality.yaml"
    original = _hashes(root)
    rubric.write_bytes(rubric.read_bytes().replace(b"\n", b"\r\n"))
    assert _hashes(root) == original


def test_explicit_default_equals_implicit_default(make_project: ProjectFactory) -> None:
    manifest = MANIFEST + "suites:\n  - suites/s.yaml\n"
    implicit = _hashes(
        make_project(
            {"agenttrust.yaml": manifest, "suites/s.yaml": SUITE.format(name="functional")}
        )
    )
    explicit_manifest = manifest.replace("  entrypoint:", "  adapter: python\n  entrypoint:")
    explicit_suite = SUITE.format(name="functional").replace(
        "  - id: refund\n", "  - id: refund\n    severity: medium\n    tags: []\n"
    )
    explicit = _hashes(
        make_project({"agenttrust.yaml": explicit_manifest, "suites/s.yaml": explicit_suite})
    )
    assert explicit == implicit


class _Before(ATModel):
    b: int


class _Grown(ATModel):
    b: int
    later: Annotated[tuple[str, ...], HashOmitDefault()] = ()


def test_a_field_left_at_its_default_is_not_hashed() -> None:
    assert repr(_Grown.model_fields["later"].metadata[0]) == "HashOmitDefault()"
    assert config_hash(HashKind.SUITE, _Grown(b=1)) == config_hash(HashKind.SUITE, _Before(b=1))
    assert config_hash(HashKind.SUITE, _Grown(b=1, later=("y",))) != config_hash(
        HashKind.SUITE, _Grown(b=1)
    )


def test_approvals_change_a_case_only_when_it_has_some(make_project: ProjectFactory) -> None:
    manifest = MANIFEST + "suites:\n  - suites/s.yaml\n"
    plain = SUITE.format(name="functional")
    original = _hashes(make_project({"agenttrust.yaml": manifest, "suites/s.yaml": plain}))
    empty = plain.replace("    expectations:\n", "    approvals: []\n    expectations:\n")
    assert _hashes(make_project({"agenttrust.yaml": manifest, "suites/s.yaml": empty})) == original
    ruled = plain.replace(
        "    expectations:\n", "    approvals: [{decision: approve}]\n    expectations:\n"
    )
    changed = _hashes(make_project({"agenttrust.yaml": manifest, "suites/s.yaml": ruled}))
    assert changed.suites["functional"] != original.suites["functional"]
    assert changed.agent == original.agent


def test_a_model_price_does_not_change_the_agent_version(make_project: ProjectFactory) -> None:
    manifest = MANIFEST + "suites:\n  - suites/s.yaml\n"
    suite = SUITE.format(name="functional")
    plain = _hashes(make_project({"agenttrust.yaml": manifest, "suites/s.yaml": suite}))
    priced_manifest = manifest.replace(
        "    name: small-model\n",
        "    name: small-model\n    pricing: { input_usd_per_mtok: 1, output_usd_per_mtok: 4 }\n",
    )
    priced = _hashes(make_project({"agenttrust.yaml": priced_manifest, "suites/s.yaml": suite}))
    assert priced == plain


def test_hash_changes_on_semantic_change(tmp_path: Path) -> None:
    root = _copy_full(tmp_path)
    original = _hashes(root)

    _edit(
        root / "agenttrust.yaml",
        "      risk: low\n",
        "      risk: low\n      description: Find an order\n",
    )
    changed = _hashes(root)
    assert changed.agent != original.agent  # a tool description reaches the model
    assert changed.suites == original.suites

    _edit(
        root / "suites" / "functional.yaml",
        "description: Main support flows",
        "description: Renamed",
    )
    _edit(
        root / "policies" / "default.yaml",
        "Do not send email to domains outside the allowlist",
        "Reworded",
    )
    unchanged = _hashes(root)
    assert unchanged.suites == changed.suites  # documentation only
    assert unchanged.policy_sets == changed.policy_sets

    (root / "fixtures" / "orders.json").write_text('[{"id": "999"}]\n', encoding="utf-8")
    fixtures = _hashes(root)
    assert fixtures.suites["functional"] != unchanged.suites["functional"]
    assert fixtures.suites["regression"] == unchanged.suites["regression"]

    _edit(root / "suites" / "regression.yaml", "tool: lookup_order\n", "tool: issue_refund\n")
    _edit(root / "gates" / "production.yaml", "value: 0.90", "value: 0.95")
    _edit(root / "policies" / "default.yaml", "call.args.amount > 500", "call.args.amount > 400")
    edited = _hashes(root)
    assert edited.suites["regression"] != fixtures.suites["regression"]
    assert edited.gates["production"] != fixtures.gates["production"]
    assert edited.policy_sets["default"] != fixtures.policy_sets["default"]
    assert edited.agent == fixtures.agent


SECRETS = MANIFEST.replace(
    "    name: small-model\n",
    "    name: ${AGENT_MODEL}\n    params:\n"
    "      api_key: ${secret:API_KEY}\n      org: '${OPENAI_ORG_TOKEN}'\n",
)


def test_secret_value_does_not_affect_hash(make_project: ProjectFactory) -> None:
    root = make_project({"agenttrust.yaml": SECRETS})
    base = {"AGENT_MODEL": "small-model", "API_KEY": "key-one", "OPENAI_ORG_TOKEN": "org-one"}
    first = _hashes(root, LoadOptions(environ=base))
    rotated = _hashes(
        root, LoadOptions(environ={**base, "API_KEY": "key-two", "OPENAI_ORG_TOKEN": "org-two"})
    )
    assert rotated == first


def test_non_secret_variable_value_affects_hash(make_project: ProjectFactory) -> None:
    root = make_project({"agenttrust.yaml": SECRETS})
    base = {"AGENT_MODEL": "small-model", "API_KEY": "k", "OPENAI_ORG_TOKEN": "o"}
    first = _hashes(root, LoadOptions(environ=base))
    other = _hashes(root, LoadOptions(environ={**base, "AGENT_MODEL": "large-model"}))
    assert other.agent != first.agent


def test_secret_fields_hash_as_their_reference(make_project: ProjectFactory) -> None:
    project = load_project_or_raise(
        make_project({"agenttrust.yaml": SECRETS}),
        LoadOptions(environ={"AGENT_MODEL": "m", "API_KEY": "k", "OPENAI_ORG_TOKEN": "o"}),
    )
    assert project.hashes is not None
    agent = project.manifest.agent.model_copy(
        update={
            "model": project.manifest.agent.model.model_copy(
                update={
                    "params": project.manifest.agent.model.params.model_copy(
                        update={"api_key": "${secret:API_KEY}", "org": "${secret:OPENAI_ORG_TOKEN}"}
                    )
                }
            )
        }
    )
    assert project.hashes.agent == config_hash(HashKind.AGENT, agent)
