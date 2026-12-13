"""Run references: an id, latest, a tag and the latest run on a branch."""

from __future__ import annotations

from pathlib import Path

import pytest
from experiment_runs import TrialSpec, make_run, persist

from agenttrust_core.errors import CompareError, CorruptRecordError
from agenttrust_core.experiments import resolve_run_ref
from agenttrust_core.models.domain import RunManifest, TrialRecord
from agenttrust_core.models.ids import new_id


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


def test_latest_skips_a_fresh_baseline_and_a_gate_extension(tmp_path: Path) -> None:
    from datetime import UTC, datetime, timedelta

    from agenttrust_core.models.enums import RunTrigger

    started = datetime(2026, 12, 1, tzinfo=UTC)
    base = _on_branch(make_run((TrialSpec("alpha"),), started_at=started), "main")
    baseline = _on_branch(
        make_run(
            (TrialSpec("alpha"),),
            trigger=RunTrigger.BASELINE,
            started_at=started + timedelta(hours=1),
        ),
        "main",
    )
    extension = _on_branch(
        make_run(
            (TrialSpec("alpha"),),
            trigger=RunTrigger.RERUN,
            started_at=started + timedelta(hours=2),
        ),
        "main",
    )
    extended = extension[0].model_copy(
        update={"run": extension[0].run.model_copy(update={"extends": base[0].run.id})}
    )
    store = persist(tmp_path, base, baseline, (extended, extension[1]))
    assert resolve_run_ref(store, "latest") == base[0].run.id
    assert resolve_run_ref(store, "branch:main@latest") == base[0].run.id


def test_latest_skips_a_corrupt_run_and_an_empty_branch_is_not_a_reference(
    tmp_path: Path,
) -> None:
    kept = make_run((TrialSpec("alpha"),))
    store = persist(tmp_path, kept)
    store.objects.put(f"runs/{new_id('run')}/manifest.json", b"{")
    assert resolve_run_ref(store, "latest") == kept[0].run.id
    with pytest.raises(CompareError, match="unknown run reference"):
        resolve_run_ref(store, "branch:@latest")


def test_a_branch_scan_skips_runs_without_a_branch_or_a_readable_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _on_branch(make_run((TrialSpec("alpha"),)), "main")
    unnamed = make_run((TrialSpec("alpha"),))
    unreadable = _on_branch(make_run((TrialSpec("alpha"),)), "main")
    store = persist(tmp_path, target, unnamed, unreadable)
    read = store.get_run
    reads: list[str] = []

    def flaky(run_id: str) -> RunManifest:
        # The listing reads the manifest first; it breaks before the second read.
        reads.append(run_id)
        if run_id == unreadable[0].run.id and reads.count(run_id) > 1:
            raise CorruptRecordError("unreadable")
        return read(run_id)

    monkeypatch.setattr(store, "get_run", flaky)
    assert resolve_run_ref(store, "branch:main@latest") == target[0].run.id
