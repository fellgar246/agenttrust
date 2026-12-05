"""The threat model cites repository paths, and those paths have to keep existing."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
THREAT_MODEL = REPO_ROOT / "docs" / "threat-model.md"

_FENCED_BLOCK = re.compile(r"^```.*?^```", re.MULTILINE | re.DOTALL)
_INLINE_CODE = re.compile(r"(?<!`)`([^`\n]+)`(?!`)")
_PATH_PREFIXES = ("packages/", "tests/", "docs/", "examples/", ".github/")
_EXACT_PATHS = frozenset({".pre-commit-config.yaml", "uv.lock"})
_THREAT_ROW = re.compile(r"^\|\s*(TM-\d{2})\s*\|")
_SEPARATOR_CELL = re.compile(r":?-{3,}:?")
_REVIEWED_ON = re.compile(r"Last reviewed:\s*(\d{4}-\d{2}-\d{2})\b")


@dataclass(frozen=True)
class ParsedThreatModel:
    """Evidence paths and threat ids read from one Markdown document."""

    paths: tuple[str, ...]
    missing_paths: tuple[str, ...]
    threat_ids: tuple[str, ...]
    duplicate_ids: tuple[str, ...]
    reviewed_on: str | None


def parse_threat_model(markdown: str, *, root: Path) -> ParsedThreatModel:
    """Read evidence paths, threat ids and the review date from ``markdown``.

    A path is an inline code span that starts with ``packages/``, ``tests/``,
    ``docs/``, ``examples/`` or ``.github/``, or that is exactly
    ``.pre-commit-config.yaml`` or ``uv.lock``. Other spans are left out.

    A threat id is the first cell of a row in a table whose header has a STRIDE
    column, when that cell is ``TM-`` and two digits. The open-items table cites
    those ids again and does not define them.
    """
    prose = _FENCED_BLOCK.sub("", markdown)
    paths = tuple(
        span.strip() for span in _INLINE_CODE.findall(prose) if _is_repository_path(span.strip())
    )
    threat_ids = _threat_ids(prose)
    return ParsedThreatModel(
        paths=paths,
        missing_paths=tuple(path for path in dict.fromkeys(paths) if not _exists(root, path)),
        threat_ids=threat_ids,
        duplicate_ids=_duplicates(threat_ids),
        reviewed_on=_reviewed_on(prose),
    )


def _is_repository_path(span: str) -> bool:
    return span in _EXACT_PATHS or span.startswith(_PATH_PREFIXES)


def _exists(root: Path, relative: str) -> bool:
    """Whether ``relative`` is a file or directory inside ``root``."""
    if relative.startswith(("/", "\\")) or "\\" in relative:
        return False
    base = root.resolve()
    candidate = (base / relative).resolve()
    try:
        candidate.relative_to(base)
    except ValueError:
        return False
    return candidate.exists()


def _threat_ids(markdown: str) -> tuple[str, ...]:
    ids: list[str] = []
    in_threat_table = False
    header_pending = False
    for line in markdown.splitlines():
        stripped = line.strip()
        if not stripped.startswith("|"):
            in_threat_table = False
            header_pending = False
            continue
        if header_pending:
            header_pending = False
            in_threat_table = _is_separator(stripped)
            continue
        if not in_threat_table and _header_has_stride(stripped):
            header_pending = True
            continue
        if in_threat_table:
            match = _THREAT_ROW.match(stripped)
            if match is not None:
                ids.append(match.group(1))
    return tuple(ids)


def _header_has_stride(line: str) -> bool:
    return "STRIDE" in _cells(line)


def _is_separator(line: str) -> bool:
    cells = _cells(line)
    return bool(cells) and all(_SEPARATOR_CELL.fullmatch(cell) for cell in cells)


def _cells(line: str) -> list[str]:
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def _duplicates(ids: tuple[str, ...]) -> tuple[str, ...]:
    seen: set[str] = set()
    repeated: list[str] = []
    for threat_id in ids:
        if threat_id in seen and threat_id not in repeated:
            repeated.append(threat_id)
        seen.add(threat_id)
    return tuple(repeated)


def _reviewed_on(markdown: str) -> str | None:
    for line in markdown.splitlines():
        match = _REVIEWED_ON.search(line)
        if match is None:
            continue
        try:
            date.fromisoformat(match.group(1))
        except ValueError:
            return None
        return match.group(1)
    return None


def test_threat_model_evidence_paths_exist() -> None:
    report = parse_threat_model(THREAT_MODEL.read_text(encoding="utf-8"), root=REPO_ROOT)
    assert report.missing_paths == (), (
        "docs/threat-model.md cites paths that are not in the repository: "
        + ", ".join(report.missing_paths)
    )


def test_threat_model_cites_at_least_thirty_paths() -> None:
    report = parse_threat_model(THREAT_MODEL.read_text(encoding="utf-8"), root=REPO_ROOT)
    assert len(report.paths) >= 30, len(report.paths)


def test_threat_model_has_a_review_date() -> None:
    report = parse_threat_model(THREAT_MODEL.read_text(encoding="utf-8"), root=REPO_ROOT)
    assert report.reviewed_on is not None, (
        "docs/threat-model.md needs a Last reviewed: line with a YYYY-MM-DD date"
    )


def test_threat_ids_are_unique_and_consecutive() -> None:
    report = parse_threat_model(THREAT_MODEL.read_text(encoding="utf-8"), root=REPO_ROOT)
    expected = tuple(f"TM-{number:02d}" for number in range(1, len(report.threat_ids) + 1))
    assert report.threat_ids, "no threat table with a STRIDE column was found"
    assert report.duplicate_ids == (), report.duplicate_ids
    assert report.threat_ids == expected


def test_parse_threat_model_reports_a_missing_path_a_non_path_and_a_duplicate_id(
    tmp_path: Path,
) -> None:
    markdown = """\
See `packages/missing.py`, the code `SEC-004` and a field `${secret:TOKEN}`.

| ID | STRIDE | Threat |
|---|---|---|
| TM-01 | E | first |
| TM-01 | E | again |
"""
    report = parse_threat_model(markdown, root=tmp_path)
    assert report.paths == ("packages/missing.py",)
    assert report.missing_paths == ("packages/missing.py",)
    assert "SEC-004" not in report.paths
    assert "${secret:TOKEN}" not in report.paths
    assert report.duplicate_ids == ("TM-01",)
    assert report.threat_ids == ("TM-01", "TM-01")
