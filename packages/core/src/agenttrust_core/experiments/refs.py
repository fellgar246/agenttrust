"""Turn a compare reference into a run id.

A reference is a run id (with or without the ``run:`` prefix), ``latest``,
``tag:<name>`` or ``branch:<name>@latest``. ``latest`` and ``branch:<name>@latest``
skip a fresh baseline and a gate extension: those runs continue another one.
An unknown reference names itself and what does exist, and never includes a
trial's input or output.
"""

from __future__ import annotations

from typing import Final

from agenttrust_core.errors import (
    CompareError,
    CorruptRecordError,
    RunNotFoundError,
    TagNotFoundError,
)
from agenttrust_core.models.enums import RunStatus, RunTrigger
from agenttrust_core.models.ids import is_valid_id
from agenttrust_core.store.base import CORRUPT, ResultStore, RunFilter

__all__ = ["resolve_run_ref"]

_BRANCH_SCAN: Final = 10_000
"""Newest completed runs inspected for ``branch:<name>@latest``."""
_DERIVED: Final = frozenset({RunTrigger.BASELINE, RunTrigger.RERUN})
"""A fresh baseline and a gate extension continue another run. They are not ``latest``."""
_TAG_PREFIX: Final = "tag:"
_BRANCH_PREFIX: Final = "branch:"
_BRANCH_SUFFIX: Final = "@latest"


def resolve_run_ref(store: ResultStore, ref: str) -> str:
    """The run id ``ref`` points at.

    Raises:
        CompareError: ``ref`` is not a known form, or a tag or branch matches nothing.
        RunNotFoundError: a run id is well formed but not in the store. Raised later,
            by the read that uses the id.
    """
    if ref == "latest":
        return _latest(store)
    if ref.startswith("run:"):
        ref = ref.removeprefix("run:")
    if is_valid_id(ref, "run"):
        return ref
    if ref.startswith(_TAG_PREFIX):
        return _tag(store, ref.removeprefix(_TAG_PREFIX))
    if ref.startswith(_BRANCH_PREFIX) and ref.endswith(_BRANCH_SUFFIX):
        branch = ref.removeprefix(_BRANCH_PREFIX).removesuffix(_BRANCH_SUFFIX)
        if branch:
            return _branch(store, branch)
    raise CompareError(
        f"unknown run reference {ref!r}; use a run id, latest, tag:<name> or branch:<name>@latest"
    )


def _latest(store: ResultStore) -> str:
    for summary in store.list_runs(limit=20):
        if summary.status != CORRUPT and summary.trigger not in _DERIVED:
            return summary.run_id
    raise CompareError("latest does not match any run")


def _tag(store: ResultStore, name: str) -> str:
    try:
        return store.resolve_tag(name)
    except TagNotFoundError:
        names = ", ".join(tag for tag, _run_id in store.list_tags()) or "none"
        raise CompareError(f"tag {name!r} is not set; tags: {names}") from None


def _branch(store: ResultStore, branch: str) -> str:
    seen: list[str] = []
    completed = frozenset({RunStatus.COMPLETED})
    for summary in store.list_runs(RunFilter(status=completed), limit=_BRANCH_SCAN):
        try:
            manifest = store.get_run(summary.run_id)
        except (CorruptRecordError, RunNotFoundError):
            continue
        if manifest.run.trigger in _DERIVED:
            continue
        recorded = manifest.run.env.git_branch
        if recorded == branch:
            return summary.run_id
        if recorded and recorded not in seen:
            seen.append(recorded)
    known = ", ".join(seen) or "none"
    raise CompareError(f"branch {branch!r} has no completed run; branches: {known}")
