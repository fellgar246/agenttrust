"""Build the redactor of one project.

``redactor_for`` is the only place that turns a ``redaction:`` block into layers.
The log redactor does not use it: a log line gets the patterns and not the payload
layers, and it must not fail when a detector is missing.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol

from agenttrust_core.redaction.detectors import load_detectors
from agenttrust_core.redaction.layered import LayeredRedactor
from agenttrust_core.redaction.values import Redactor

if TYPE_CHECKING:
    from agenttrust_core.config.project import LoadedProject

__all__ = ["redactor_for"]


class _ExtraRedactor(Protocol):
    def redact(self, text: str) -> str: ...

    def redact_bytes(self, data: bytes) -> bytes: ...


def redactor_for(project: LoadedProject, *, extra: _ExtraRedactor | None = None) -> LayeredRedactor:
    """The redactor that stores or sends this project's data.

    Exact values are the secrets the project loaded. Patterns, entropy, PII and
    detectors come from ``project.manifest.redaction``. ``extra`` runs last.

    Raises:
        DetectorNotInstalledError: a listed detector has no entry point.
        DetectorWithoutFindError: a detector has no ``find`` method.
    """
    config = project.manifest.redaction
    redactor = LayeredRedactor(Redactor(project.secrets.values()), extra=extra)
    redactor.use(config, detectors=load_detectors(config.detectors))
    return redactor
