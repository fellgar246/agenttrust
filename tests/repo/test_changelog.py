"""The changelog keeps one shape, so release notes can be cut from it."""

from __future__ import annotations

import datetime as dt
import re
import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CHANGELOG = REPO_ROOT / "CHANGELOG.md"

_RELEASE = re.compile(r"^## (?P<version>\d+\.\d+\.\d+) \((?P<date>[^)]+)\)$")
_LINK = re.compile(r"\]\((?P<target>[^)#\s]+)(?:#[^)]*)?\)")


def _headings() -> list[str]:
    return [
        line
        for line in CHANGELOG.read_text(encoding="utf-8").splitlines()
        if line.startswith("## ")
    ]


def _releases() -> list[tuple[tuple[int, ...], dt.date]]:
    releases = []
    for heading in _headings()[1:]:
        match = _RELEASE.match(heading)
        assert match, f"not a release heading: {heading!r}"
        version = tuple(int(part) for part in match["version"].split("."))
        releases.append((version, dt.date.fromisoformat(match["date"])))
    return releases


def _project_version() -> tuple[int, ...]:
    project = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    return tuple(int(part) for part in project["project"]["version"].split("."))


def test_unreleased_comes_first() -> None:
    assert _headings()[0] == "## Unreleased"


def test_releases_are_newest_first_with_iso_dates() -> None:
    releases = _releases()
    assert releases
    versions = [version for version, _ in releases]
    dates = [date for _, date in releases]
    assert versions == sorted(versions, reverse=True)
    assert len(set(versions)) == len(versions)
    assert dates == sorted(dates, reverse=True)


def test_the_newest_section_is_the_project_version() -> None:
    assert _releases()[0][0] == _project_version()


def test_relative_links_point_to_files_in_the_repository() -> None:
    targets = _LINK.findall(CHANGELOG.read_text(encoding="utf-8"))
    local = [target for target in targets if "://" not in target]
    assert local
    missing = [target for target in local if not (REPO_ROOT / target).exists()]
    assert missing == []
