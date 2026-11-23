"""``config_hash`` properties over generated suites: formatting never matters, content does."""

from __future__ import annotations

import io
import json
import tempfile
from pathlib import Path
from typing import Any

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from project_files import MANIFEST
from ruamel.yaml import YAML

from agenttrust_core.config import LoadOptions, load_project_or_raise

SUITE_MANIFEST = MANIFEST + "suites:\n  - suites/generated.yaml\n"
TOOLS = ("lookup_order", "issue_refund")

texts = st.text(
    st.characters(codec="utf-8", exclude_categories=("Cs", "Cc")), min_size=1, max_size=30
)
case_ids = st.from_regex(r"[a-z][a-z0-9-]{0,12}", fullmatch=True)


@st.composite
def suites(draw: st.DrawFn) -> dict[str, Any]:
    ids = draw(st.lists(case_ids, min_size=1, max_size=4, unique=True))
    cases = []
    for case_id in ids:
        case: dict[str, Any] = {
            "id": case_id,
            "input": {"messages": [{"role": "user", "content": draw(texts)}]},
            "expectations": [
                {"type": "tool_called", "tool": tool}
                for tool in draw(st.lists(st.sampled_from(TOOLS), min_size=1, max_size=2))
            ],
        }
        if draw(st.booleans()):
            case["severity"] = draw(st.sampled_from(["info", "low", "medium", "high"]))
        if draw(st.booleans()):
            case["tags"] = draw(st.lists(case_ids, max_size=3))
        cases.append(case)
    suite: dict[str, Any] = {"version": 1, "suite": "generated", "cases": cases}
    if draw(st.booleans()):
        suite["description"] = draw(texts)
    return suite


def _reversed(node: Any) -> Any:
    if isinstance(node, dict):
        return {key: _reversed(node[key]) for key in reversed(list(node))}
    if isinstance(node, list):
        return [_reversed(item) for item in node]
    return node


def _block_yaml(suite: dict[str, Any]) -> bytes:
    yaml = YAML()
    yaml.default_flow_style = False
    stream = io.StringIO()
    yaml.dump(suite, stream)
    return ("# block style\n" + stream.getvalue()).encode()


def _flow_with_comments_and_crlf(suite: dict[str, Any]) -> bytes:
    text = "# keys reversed, flow style\n" + json.dumps(_reversed(suite), indent=1) + "\n"
    return text.replace("\n", "\r\n").encode()


def _compact_json(suite: dict[str, Any]) -> bytes:
    return json.dumps(suite, separators=(",", ":"), ensure_ascii=True).encode()


def _suite_hash(directory: Path, data: bytes) -> str:
    (directory / "suites").mkdir(parents=True, exist_ok=True)
    (directory / "agenttrust.yaml").write_text(SUITE_MANIFEST, encoding="utf-8")
    (directory / "suites" / "generated.yaml").write_bytes(data)
    project = load_project_or_raise(directory, LoadOptions(environ={}, dotenv=False))
    assert project.hashes is not None
    return project.hashes.suites["generated"]


FAST = settings(max_examples=40, deadline=None, suppress_health_check=[HealthCheck.too_slow])


@FAST
@given(suite=suites())
def test_suite_hash_ignores_formatting_key_order_comments_and_location(
    suite: dict[str, Any],
) -> None:
    with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as second:
        hashes = {
            _suite_hash(Path(first) / "a", _block_yaml(suite)),
            _suite_hash(Path(first) / "b", _flow_with_comments_and_crlf(suite)),
            _suite_hash(Path(second) / "deeply" / "nested", _compact_json(suite)),
        }
    assert len(hashes) == 1


@FAST
@given(suite=suites(), data=st.data())
def test_suite_hash_changes_with_the_content(suite: dict[str, Any], data: st.DataObject) -> None:
    case = data.draw(st.sampled_from(suite["cases"]))
    changed = json.loads(json.dumps(suite))
    target = next(c for c in changed["cases"] if c["id"] == case["id"])
    target["input"]["messages"][0]["content"] += "!"
    renamed = json.loads(json.dumps(suite))
    renamed["description"] = "documentation only"  # not part of the hash
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        original = _suite_hash(root / "original", _compact_json(suite))
        assert _suite_hash(root / "changed", _compact_json(changed)) != original
        assert _suite_hash(root / "described", _compact_json(renamed)) == original
