"""``.env`` parsing: the closed grammar, and bad lines reported without their content."""

from __future__ import annotations

from pathlib import Path

import pytest

from agenttrust_core.config.diagnostics import IssueCode
from agenttrust_core.config.dotenv import parse_dotenv, read_dotenv


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("NAME=value", "value"),
        ("export NAME=value", "value"),
        ("  NAME = spaced value  ", "spaced value"),
        ("NAME=", ""),
        ("NAME=value # comment", "value"),
        ("NAME=val#ue", "val#ue"),
        ("NAME='single # quoted'", "single # quoted"),
        ("NAME='no \\n escapes'", "no \\n escapes"),
        ('NAME="a\\nb\\tc\\"d\\\\e\\r"', 'a\nb\tc"d\\e\r'),
        ('NAME="quoted" # comment', "quoted"),
        ("NAME=${OTHER}", "${OTHER}"),
        ("NAME=sk-with=equals", "sk-with=equals"),
        ("_lower_1=x", "x"),
    ],
)
def test_assignments(line: str, expected: str) -> None:
    parsed = parse_dotenv(line + "\n")
    assert parsed.issues == ()
    assert list(parsed.values.values()) == [expected]


def test_comments_blank_lines_and_last_value_wins() -> None:
    parsed = parse_dotenv("# comment\n\n   \nA=1\n  # indented comment\nA=2\nB=3\r\n")
    assert parsed.values == {"A": "2", "B": "3"}


@pytest.mark.parametrize(
    ("line", "reason"),
    [
        ("no equals sign sk-hidden", "expected NAME=value"),
        ("1NAME=sk-hidden", "expected NAME=value"),
        ("BAD NAME=sk-hidden", "expected NAME=value"),
        ('NAME="sk-hidden', "double-quoted value is not closed"),
        ("NAME='sk-hidden", "single-quoted value is not closed"),
        ('NAME="sk-hidden" trailing', "unexpected text after a quoted value"),
        ('NAME="sk-\\xhidden"', "unknown escape"),
    ],
)
def test_bad_lines_are_reported_without_content(line: str, reason: str) -> None:
    parsed = parse_dotenv(f"GOOD=1\n{line}\n")
    assert parsed.values == {"GOOD": "1"}
    (issue,) = parsed.issues
    assert (issue.code, issue.severity, issue.file, issue.line) == (
        IssueCode.INVALID_DOTENV_LINE,
        "warning",
        ".env",
        2,
    )
    assert reason in issue.message
    assert "hidden" not in issue.model_dump_json()


def test_read_missing_file_is_empty(tmp_path: Path) -> None:
    parsed = read_dotenv(tmp_path / ".env", max_bytes=100)
    assert (parsed.values, parsed.issues) == ({}, ())


def test_read_strips_a_byte_order_mark(tmp_path: Path) -> None:
    (tmp_path / ".env").write_bytes(b"\xef\xbb\xbfA=1\n")
    assert read_dotenv(tmp_path / ".env", max_bytes=100).values == {"A": "1"}


def test_read_refuses_a_huge_file(tmp_path: Path) -> None:
    (tmp_path / ".env").write_bytes(b"A=1\n" * 100)
    parsed = read_dotenv(tmp_path / ".env", max_bytes=100)
    assert parsed.values == {}
    (issue,) = parsed.issues
    assert (issue.code, issue.severity) == (IssueCode.LIMIT_EXCEEDED, "error")
