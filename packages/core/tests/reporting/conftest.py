from __future__ import annotations

import pytest
from project_files import ProjectFactory
from report_runs import StoredRun, make_stored_run


@pytest.fixture
def stored_run(make_project: ProjectFactory, monkeypatch: pytest.MonkeyPatch) -> StoredRun:
    for variable in ("CI", "GITHUB_ACTIONS", "GITLAB_CI"):
        monkeypatch.delenv(variable, raising=False)
    return make_stored_run(make_project)
