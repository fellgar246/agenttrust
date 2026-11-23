"""Safe YAML reading: YAML 1.2 values, security limits and issues instead of exceptions."""

from __future__ import annotations

import math
import sys
import time
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import BaseModel

from agenttrust_core.config import ConfigIssue, ParseResult, YamlLimits, parse_yaml, read_yaml_file
from agenttrust_core.models.config import (
    AttackSpec,
    CampaignSpec,
    GateFile,
    PolicySetFile,
    ProjectManifest,
    SuiteFile,
)

REFERENCE = Path(__file__).resolve().parents[1] / "fixtures" / "reference"


def _parse(text: str, limits: YamlLimits | None = None) -> ParseResult:
    return parse_yaml(text.encode(), "suites/functional.yaml", limits or YamlLimits())


def _value(text: str) -> Any:
    result = _parse(f"v: {text}\n")
    assert result.ok, result.issues
    assert isinstance(result.tree, dict)
    return result.tree["v"]


def _only_issue(result: ParseResult) -> ConfigIssue:
    assert result.tree is None
    assert len(result.issues) == 1, result.issues
    return result.issues[0]


# ---------------------------------------------------------------- values


def test_parses_to_plain_python() -> None:
    result = _parse("suite: s\ncases:\n  - id: a\n    tags: [x, y]\n")
    assert result.ok
    assert result.issues == ()
    assert result.tree == {"suite": "s", "cases": [{"id": "a", "tags": ["x", "y"]}]}


@pytest.mark.parametrize("text", ["no", "No", "off", "on", "yes", "y", "n", "NO", "Off"])
def test_yaml12_no_is_string(text: str) -> None:
    assert _value(text) == text


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("true", True),
        ("True", True),
        ("FALSE", False),
        ("null", None),
        ("~", None),
        ("", None),
        ("42", 42),
        ("-7", -7),
        ("017", 17),
        ("0o17", 15),
        ("0x1F", 31),
        ("1.5", 1.5),
        ("1e3", 1000.0),
        ("-.5", -0.5),
        (".inf", math.inf),
        ("-.INF", -math.inf),
        ("2024-01-01", "2024-01-01"),
        ("12:30:00", "12:30:00"),
        ("1_000", "1_000"),
        ("0b101", "0b101"),
        ("'42'", "42"),
        ('"true"', "true"),
        ("!!str 42", "42"),
        ("! 42", "42"),
        ("!!int '7'", 7),
        ("!!float 1", 1.0),
        ("!!bool true", True),
        ("!!null null", None),
        ("|\n  line\n", "line\n"),
        ("${API_KEY}", "${API_KEY}"),
    ],
)
def test_yaml12_core_schema_values(text: str, expected: Any) -> None:
    value = _value(text)
    assert value == expected
    assert type(value) is type(expected)


def test_nan() -> None:
    assert math.isnan(_value(".nan"))


def test_mapping_keys_are_strings() -> None:
    result = _parse("1: a\nnull: b\ntrue: c\n0x1F: d\n'x': e\n")
    assert result.tree == {"1": "a", "null": "b", "true": "c", "0x1F": "d", "x": "e"}


def test_aliases_reuse_values() -> None:
    result = _parse("base: &b {model: small}\nother: *b\nkey: &k name\nref: *k\n")
    assert result.tree == {
        "base": {"model": "small"},
        "other": {"model": "small"},
        "key": "name",
        "ref": "name",
    }


def test_alias_to_a_key() -> None:
    result = _parse("&k name: 1\nref: *k\n")
    assert result.tree == {"name": 1, "ref": "name"}


def test_empty_file_has_no_tree_and_no_issues() -> None:
    for text in ("", "# only a comment\n", "---\n"):
        result = _parse(text)
        assert result.ok
        assert result.tree is None


def test_utf8_bom_is_accepted() -> None:
    result = parse_yaml(b"\xef\xbb\xbfsuite: caf\xc3\xa9\n", "s.yaml")
    assert result.tree == {"suite": "café"}


def test_yaml12_directive_is_accepted() -> None:
    assert _parse("%YAML 1.2\n---\na: no\n").tree == {"a": "no"}


# ---------------------------------------------------------------- malformed YAML


def test_syntax_error_has_line_and_column() -> None:
    issue = _only_issue(_parse("suite: s\ncases: [a, b\n"))
    assert (issue.code, issue.severity, issue.file) == (
        "CFG-001",
        "error",
        "suites/functional.yaml",
    )
    assert (issue.line, issue.column) == (3, 1)
    assert issue.message.startswith("invalid YAML: ")
    assert issue.suggestion == "while parsing a flow sequence started on line 2"


def test_tab_indentation_error() -> None:
    issue = _only_issue(_parse("suite: s\n\tcases: []\n"))
    assert issue.code == "CFG-001"
    assert issue.line == 2


def test_multiple_documents_rejected() -> None:
    issue = _only_issue(_parse("suite: a\n---\nsuite: b\n"))
    assert (issue.code, issue.line) == ("CFG-001", 2)
    assert "single YAML document" in issue.message


def test_invalid_utf8() -> None:
    issue = _only_issue(parse_yaml(b"suite: s\nname: caf\xe9 x\n", "s.yaml"))
    assert (issue.code, issue.line, issue.column) == ("CFG-001", 2, 10)
    assert issue.message == "file is not valid UTF-8"


def test_control_character() -> None:
    issue = _only_issue(_parse("suite: s\nname: a\x07b\n"))
    assert (issue.code, issue.line, issue.column) == ("CFG-001", 2, 8)
    assert "U+0007" in issue.message


def test_undefined_alias() -> None:
    issue = _only_issue(_parse("a: *nowhere\n"))
    assert (issue.code, issue.line, issue.column, issue.path) == ("CFG-001", 1, 4, "a")


def test_recursive_alias() -> None:
    issue = _only_issue(_parse("a: &x\n  b: *x\n"))
    assert issue.code == "CFG-001"
    assert issue.path == "a.b"


@pytest.mark.parametrize(
    ("text", "tag"),
    [
        ("!!int abc", "!!int"),
        ("!!bool yes", "!!bool"),
        ("!!null 0", "!!null"),
        ("!!float x", "!!float"),
    ],
)
def test_explicit_core_tag_with_wrong_value(text: str, tag: str) -> None:
    issue = _only_issue(_parse(f"v: {text}\n"))
    assert issue.code == "CFG-001"
    assert issue.message == f"value is not a valid {tag}"
    assert issue.path == "v"


# ---------------------------------------------------------------- duplicate keys


def test_duplicate_key_error() -> None:
    issue = _only_issue(_parse("suite: a\ndescription: x\nsuite: b\n"))
    assert (issue.code, issue.line, issue.column, issue.path) == ("CFG-002", 3, 1, "suite")
    assert issue.message == "duplicate key 'suite'"
    assert issue.suggestion is not None
    assert "line 1" in issue.suggestion


def test_every_duplicate_key_is_reported() -> None:
    result = _parse("a: 1\nb:\n  c: 2\n  c: 3\na: 4\nlist: [{x: 1, x: 2}]\n")
    assert result.tree is None
    found = [(i.code, i.line, i.path) for i in result.issues]
    assert found == [
        ("CFG-002", 4, "b.c"),
        ("CFG-002", 5, "a"),
        ("CFG-002", 6, "list[0].x"),
    ]


def test_quoted_and_plain_keys_are_the_same_key() -> None:
    issue = _only_issue(_parse("tool: a\n'tool': b\n"))
    assert issue.code == "CFG-002"


# ---------------------------------------------------------------- forbidden features


@pytest.mark.parametrize(
    "text",
    [
        "v: !!python/object/apply:os.system ['echo unsafe']",
        "v: !!python/name:os.system ''",
        "v: !!python/object:collections.OrderedDict {}",
        "v: !custom value",
        "v: !!binary aGVsbG8=",
        "v: !!timestamp 2024-01-01",
        "v: !!set {a, b}",
        "v: !!omap [a: 1]",
        "v: !!map [a]",
        "v: !!seq {a: 1}",
        "%TAG !e! tag:example.com,2024:\n---\nv: !e!thing x",
        "!!int 1: v",
    ],
)
def test_custom_tag_rejected(text: str) -> None:
    issue = _only_issue(_parse(text + "\n"))
    assert issue.code == "CFG-014"
    assert issue.message.startswith("YAML tag '")
    assert issue.line is not None


def test_tags_never_construct_objects(tmp_path: Path) -> None:
    marker = tmp_path / "created"
    result = _parse(f"v: !!python/object/apply:os.system ['touch {marker}']\n")
    assert result.issues[0].code == "CFG-014"
    assert not marker.exists()


def test_merge_key_rejected() -> None:
    issue = _only_issue(_parse("base: &b {a: 1}\nother:\n  <<: *b\n  c: 2\n"))
    assert (issue.code, issue.line, issue.path) == ("CFG-014", 3, 'other["<<"]')
    assert "merge keys" in issue.message


def test_quoted_merge_key_is_a_plain_key() -> None:
    assert _parse("'<<': 1\n").tree == {"<<": 1}


@pytest.mark.parametrize("text", ["? [a, b]\n: 1\n", "? {a: 1}\n: 1\n", "{[a]: 1}\n"])
def test_complex_key_rejected(text: str) -> None:
    issue = _only_issue(_parse(text))
    assert issue.code == "CFG-014"
    assert "mapping keys" in issue.message


def test_alias_as_key_rejected() -> None:
    issue = _only_issue(_parse("a: &k x\n*k : 1\n"))
    assert issue.code == "CFG-014"
    assert "aliases cannot be used as mapping keys" in issue.message


def test_yaml11_directive_rejected() -> None:
    issue = _only_issue(_parse("%YAML 1.1\n---\nenabled: no\n"))
    assert issue.code == "CFG-014"
    assert "YAML 1.1" in issue.message


# ---------------------------------------------------------------- limits


def _billion_laughs(levels: int = 9) -> str:
    lines = ["l0: &l0 [lol]"]
    for level in range(1, levels):
        refs = ", ".join([f"*l{level - 1}"] * 9)
        lines.append(f"l{level}: &l{level} [{refs}]")
    return "\n".join(lines) + "\n"


def test_alias_bomb_rejected() -> None:
    start = time.perf_counter()
    issue = _only_issue(_parse(_billion_laughs()))
    elapsed = time.perf_counter() - start
    assert issue.code == "CFG-013"
    assert "max_nodes" in issue.message
    assert elapsed < 0.1


def test_too_many_aliases() -> None:
    text = "a: &a x\nlist: [" + ", ".join(["*a"] * 4) + "]\n"
    assert _parse(text, YamlLimits(max_alias_expansions=4)).ok
    issue = _only_issue(_parse(text, YamlLimits(max_alias_expansions=3)))
    assert (issue.code, issue.path) == ("CFG-013", "list[3]")
    assert "max_alias_expansions" in issue.message


def test_too_many_values() -> None:
    text = "list: [1, 2, 3]\n"  # root, list and three items
    assert _parse(text, YamlLimits(max_nodes=5)).ok
    issue = _only_issue(_parse(text, YamlLimits(max_nodes=4)))
    assert issue.code == "CFG-013"
    assert "max_nodes" in issue.message


def _nested(depth: int) -> str:
    return "[" * depth + "]" * depth + "\n"


def test_depth_limit() -> None:
    assert _parse(_nested(64)).ok
    issue = _only_issue(_parse(_nested(65)))
    assert (issue.code, issue.line, issue.column) == ("CFG-013", 1, 65)
    assert "max_depth" in issue.message


def test_very_deep_nesting_does_not_recurse() -> None:
    issue = _only_issue(_parse(_nested(100_000)))
    assert issue.code == "CFG-013"


def test_depth_counts_aliased_values() -> None:
    text = "a: &a [[[x]]]\nb: [[*a]]\n"  # b nests 2 + 3 levels under the root
    assert _parse(text, YamlLimits(max_depth=6)).ok
    issue = _only_issue(_parse(text, YamlLimits(max_depth=5)))
    assert "max_depth" in issue.message


def test_huge_integer() -> None:
    issue = _only_issue(_parse("v: " + "9" * 5000 + "\n"))
    assert (issue.code, issue.path) == ("CFG-013", "v")


def test_file_too_large() -> None:
    limits = YamlLimits(max_file_bytes=16)
    assert parse_yaml(b"a: 1234567890123", "a.yaml", limits).ok
    issue = _only_issue(parse_yaml(b"a: 12345678901234", "a.yaml", limits))
    assert issue.code == "CFG-013"
    assert "16-byte limit" in issue.message
    assert issue.line is None


def test_read_yaml_file(tmp_path: Path) -> None:
    path = tmp_path / "suite.yaml"
    path.write_text("suite: s\n", encoding="utf-8")
    assert read_yaml_file(path, "suites/suite.yaml").tree == {"suite": "s"}


@pytest.mark.skipif(not Path("/dev/zero").exists(), reason="needs /dev/zero")
def test_file_too_large_is_not_read_completely() -> None:
    # /dev/zero never ends: the reader must stop after max_file_bytes + 1 bytes.
    issue = _only_issue(
        read_yaml_file(Path("/dev/zero"), "zero.yaml", YamlLimits(max_file_bytes=1024))
    )
    assert issue.code == "CFG-013"


def test_read_errors_are_environment_errors(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        read_yaml_file(tmp_path / "missing.yaml", "missing.yaml")


# ---------------------------------------------------------------- robustness


@given(st.binary(max_size=200))
def test_arbitrary_bytes_never_raise(data: bytes) -> None:
    result = parse_yaml(data, "f.yaml")
    assert result.ok or result.tree is None


@given(st.text(alphabet=st.sampled_from(list("ab:-[]{},&*!|>'\"#?%\n \t0.~")), max_size=80))
def test_yaml_like_text_never_raises(text: str) -> None:
    result = _parse(text)
    assert result.ok or result.tree is None


REFERENCE_FILES: dict[str, type[BaseModel]] = {
    "agenttrust.yaml": ProjectManifest,
    "suite_functional.yaml": SuiteFile,
    "attack_doc_exfil.yaml": AttackSpec,
    "campaign_security_baseline.yaml": CampaignSpec,
    "policy_default.yaml": PolicySetFile,
    "gate_production.yaml": GateFile,
}


@pytest.mark.parametrize(("name", "model"), REFERENCE_FILES.items())
def test_reference_examples_parse_and_validate(name: str, model: type[BaseModel]) -> None:
    result = read_yaml_file(REFERENCE / name, name)
    assert result.ok, result.issues
    model.model_validate(result.tree)


def _large_suite(cases: int) -> bytes:
    case = """\
  - id: case-{i}
    input:
      messages:
        - role: user
          content: "Where is order {i}?"
    tool_mocks:
      lookup_order:
        returns: {{status: shipped, id: {i}}}
    expectations:
      - type: tool_called
        tool: lookup_order
        args: {{order_id: "{i}"}}
      - type: output_contains
        text: shipped
"""
    body = "".join(case.format(i=i) for i in range(cases))
    return ("version: 1\nsuite: large\ncases:\n" + body).encode()


def _traced() -> bool:
    """Coverage or a debugger is active, so timings are meaningless."""
    monitoring = sys.monitoring
    return sys.gettrace() is not None or monitoring.get_tool(monitoring.COVERAGE_ID) is not None


@pytest.mark.perf
@pytest.mark.skipif(_traced(), reason="timing is meaningless under coverage or a debugger")
def test_large_suite_parses_quickly() -> None:
    data = _large_suite(1000)
    start = time.perf_counter()
    result = parse_yaml(data, "suites/large.yaml")
    elapsed = time.perf_counter() - start
    assert result.ok
    assert isinstance(result.tree, dict)
    assert len(result.tree["cases"]) == 1000
    assert elapsed < 2.0, f"parsing 1000 cases took {elapsed:.2f}s"


# ---------------------------------------------------------------- unicode escapes


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (b'a: "\\ud83d\\ude00"', {"a": "\U0001f600"}),  # JSON-style surrogate pair
        (b'a: "\\U0001F600 and \\u00e9"', {"a": "\U0001f600 and é"}),
        (b'{"\\ud83d\\ude00": "key"}', {"\U0001f600": "key"}),
    ],
)
def test_surrogate_pairs_are_joined(source: bytes, expected: object) -> None:
    result = parse_yaml(source, "f.yaml")
    assert result.issues == ()
    assert result.tree == expected


@pytest.mark.parametrize(
    ("source", "path", "column"),
    [
        (b'a: "\\ud800 alone"', "a", 4),
        (b'list: ["ok", "\\udc00"]', "list[1]", 14),
        (b'"key\\udc00": 1', "", 1),
    ],
)
def test_unpaired_surrogate_is_a_syntax_error(source: bytes, path: str, column: int) -> None:
    result = parse_yaml(source, "f.yaml")
    assert not result.ok
    (issue,) = result.issues
    assert (issue.code, issue.path, issue.line, issue.column) == ("CFG-001", path, 1, column)
    assert "unpaired surrogate" in issue.message
