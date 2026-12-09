"""A publish scan names the file and position, never the secret."""

from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import quote

import fake_keys
import pytest

from agenttrust_core.errors import SecretFoundError
from agenttrust_core.models.execution import CANARY_PREFIX
from agenttrust_core.models.ids import new_id
from agenttrust_core.redaction.detectors import BoundDetector, find_secrets
from agenttrust_core.redaction.layered import RedactionRules
from agenttrust_core.redaction.scan import find_in_text, require_no_secrets, scan_path, scan_text
from agenttrust_core.redaction.values import Redactor

_CANARY = CANARY_PREFIX + "0123456789abcdef0123"


def test_a_known_key_is_located_and_not_returned() -> None:
    prefix = "note: "
    text = prefix + fake_keys.OPENAI + "\nnext"
    (start, end, kind) = find_secrets(text)[0]
    assert (start, end, kind) == (len(prefix), len(prefix) + len(fake_keys.OPENAI), "secret")
    assert fake_keys.OPENAI not in repr((start, end, kind))


def test_a_header_hides_the_key_inside_it_and_ids_stay() -> None:
    text = f"Authorization: Bearer {fake_keys.OPENAI}\n"
    assert [kind for _, _, kind in find_secrets(text)] == ["header"]
    assert find_secrets(new_id("run")) == ()
    assert find_secrets(_CANARY) == ()


def test_a_report_with_a_secret_is_refused_at_its_position(tmp_path: Path) -> None:
    report = tmp_path / "benchmarks" / "results" / "report.json"
    report.parent.mkdir(parents=True)
    report.write_text('{"note": "' + fake_keys.OPENAI + '"}\n', encoding="utf-8")
    (report.parent / "empty.bin").write_bytes(b"\0\1\2")
    with pytest.raises(
        SecretFoundError, match=r"report\.json:1:\d+: possible secret \(secret\)"
    ) as caught:
        require_no_secrets(report.parent)
    message = str(caught.value)
    assert fake_keys.OPENAI not in message
    assert caught.value.locations[0][0] == "report.json"
    assert scan_path(report.parent / "empty.bin") == ()


def test_a_clean_directory_skips_cached_files(tmp_path: Path) -> None:
    (tmp_path / "notes.txt").write_text("nothing here\n", encoding="utf-8")
    leaked = tmp_path / "__pycache__" / "config"
    leaked.parent.mkdir()
    leaked.write_text(fake_keys.OPENAI + "\n", encoding="utf-8")
    assert scan_path(tmp_path) == ()


def test_binary_and_non_utf8_files_are_skipped(tmp_path: Path) -> None:
    (tmp_path / "image.png").write_bytes(b"\x89PNG\0" + fake_keys.OPENAI.encode())
    (tmp_path / "latin1.txt").write_bytes(b"caf\xe9 " + fake_keys.OPENAI.encode())
    assert scan_path(tmp_path) == ()


def test_a_clean_path_is_allowed(tmp_path: Path) -> None:
    (tmp_path / "report.json").write_text('{"ok": true}\n', encoding="utf-8")
    require_no_secrets(tmp_path)


def test_a_finding_needs_a_location() -> None:
    with pytest.raises(ValueError, match="needs a location"):
        SecretFoundError(())


def test_project_rules_name_their_hits_and_a_built_in_hit_wins_an_overlap() -> None:
    text = (
        f"{fake_keys.OPENAI} TKT-1234 mail a@example.com card 5555555555554444 ssn 123-45-6789 tail"
    )
    rules = RedactionRules(
        entropy=False,
        patterns=(("ticket", re.compile(r"TKT-\d{4}")),),
        pii=frozenset({"email", "credit_card", "ssn"}),
        detectors=(BoundDetector("acme", lambda found: [(0, 5), (len(found) - 4, len(found))]),),
    )
    built_in = find_secrets(fake_keys.OPENAI)[0][2]
    kinds = [kind for _start, _end, kind in find_in_text(text, rules)]
    assert kinds == [built_in, "ticket", "email", "credit_card", "ssn", "acme"]


_LOADED = 'orchid "lantern" passphrase'
"""A loaded secret with no known format and low entropy: only its exact value finds it."""


@pytest.mark.parametrize(
    "form",
    [
        _LOADED,
        json.dumps(_LOADED)[1:-1],
        json.dumps(json.dumps(_LOADED)[1:-1])[1:-1],
        quote(_LOADED, safe=""),
    ],
    ids=["plain", "json", "json-twice", "url"],
)
def test_a_loaded_secret_is_found_by_its_exact_value_in_each_form(form: str) -> None:
    text = "value: " + form + "\n"
    assert find_in_text(text) == ()
    assert find_in_text(text, known=Redactor([_LOADED])) == (
        (len("value: "), len("value: ") + len(form), "secret"),
    )


def test_a_loaded_secret_wins_over_a_hit_it_overlaps() -> None:
    text = "auth " + fake_keys.OPENAI
    assert find_in_text(text, known=Redactor([fake_keys.OPENAI])) == (
        (len("auth "), len(text), "secret"),
    )
    rules = RedactionRules(patterns=(("token", re.compile(r"auth \S+")),))
    assert find_in_text(text, rules, Redactor([fake_keys.OPENAI])) == (
        (len("auth "), len(text), "secret"),
    )


def test_a_redactor_without_values_finds_nothing() -> None:
    assert Redactor().find(_LOADED) == ()


def test_text_about_to_be_written_is_reported_under_its_name() -> None:
    hits = scan_text("ok\n  " + _LOADED, "out/summary.md", known=Redactor([_LOADED]))
    assert [(hit.path, hit.line, hit.column, hit.kind) for hit in hits] == [
        ("out/summary.md", 2, 3, "secret")
    ]


def test_a_path_is_refused_for_a_loaded_secret(tmp_path: Path) -> None:
    path = tmp_path / "summary.md"
    path.write_text(_LOADED, encoding="utf-8")
    assert scan_path(path) == ()
    with pytest.raises(SecretFoundError, match=r"summary.md:1:1"):
        require_no_secrets(path, known=Redactor([_LOADED]))
