"""``report.json``: the ``RunReport`` as JSON (schema ``domain/run-report.v1``)."""

from __future__ import annotations

from agenttrust_core.models.domain import RunReport

__all__ = ["render_json"]


def render_json(report: RunReport) -> bytes:
    return report.model_dump_json(indent=2).encode("utf-8") + b"\n"
