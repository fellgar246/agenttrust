"""Run references: an id, latest, a tag and the latest run on a branch."""

from __future__ import annotations

from pathlib import Path

import pytest
from experiment_runs import TrialSpec, make_run, persist

from agenttrust_core.errors import CompareError
from agenttrust_core.experiments import resolve_run_ref
from agenttrust_core.models.domain import RunManifest, TrialRecord


def _on_branch(
    run: tuple[RunManifest, tuple[TrialRecord, ...]], branch: str
) -> tuple[RunManifest, tuple[TrialRecord, ...]]:
    manifest, records = run
    env = manifest.run.env.model_copy(update={"git_branch": branch})
    updated = manifest.model_copy(update={"run": manifest.run.model_copy(update={"env": env})})
    return updated, records


def test_a_run_id_latest_a_tag_and_a_branch_resolve(tmp_path: Path) -> None:
    older = _on_branch(make_run((TrialSpec("alpha"),)), "main")
    feature = _on_branch(make_run((TrialSpec("alpha"),)), "feature")
    newer = _on_branch(make_run((TrialSpec("alpha"),)), "main")
    store = persist(tmp_path, older, feature, newer)
    older_id, feature_id, newer_id = older[0].run.id, feature[0].run.id, newer[0].run.id
    store.set_tag("prod-current", older_id)

    assert resolve_run_ref(store, newer_id) == newer_id
    assert resolve_run_ref(store, f"run:{feature_id}") == feature_id
    assert resolve_run_ref(store, "latest") == newer_id
    assert resolve_run_ref(store, "tag:prod-current") == older_id
    assert resolve_run_ref(store, "branch:main@latest") == newer_id
    assert resolve_run_ref(store, "branch:feature@latest") == feature_id

    store.set_tag("prod-current", newer_id)
    assert resolve_run_ref(store, "tag:prod-current") == newer_id


def test_an_unknown_reference_names_what_exists(tmp_path: Path) -> None:
    main = _on_branch(make_run((TrialSpec("alpha"),)), "main")
    store = persist(tmp_path, main)
    store.set_tag("prod-current", main[0].run.id)

    empty = persist(tmp_path / "empty")
    with pytest.raises(CompareError, match="latest does not match"):
        resolve_run_ref(empty, "latest")

    with pytest.raises(CompareError, match="not set") as missing_tag:
        resolve_run_ref(store, "tag:missing")
    assert "prod-current" in str(missing_tag.value)

    with pytest.raises(CompareError, match="no completed run") as missing_branch:
        resolve_run_ref(store, "branch:feature@latest")
    assert "main" in str(missing_branch.value)

    with pytest.raises(CompareError, match="unknown run reference") as unknown:
        resolve_run_ref(store, "yesterday")
    assert "yesterday" in str(unknown.value)
