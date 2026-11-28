"""Read an imported trace as the trajectory policies and evaluators see.

A ``TraceEnvelope`` is still the raw spans. This is the step before a check:
redaction runs on those spans, and only the redacted text is parsed. The same
function reads a native trace, so an offline policy reports the same violations
for both.
"""

from __future__ import annotations

import json
from collections.abc import Collection

from agenttrust_core.models.trajectory import Trajectory
from agenttrust_core.providers.base import TraceEnvelope
from agenttrust_core.redaction.layered import LayeredRedactor
from agenttrust_core.redaction.spans import redact_trace

__all__ = ["trajectory_from_envelope"]


def trajectory_from_envelope(
    envelope: TraceEnvelope,
    redactor: LayeredRedactor,
    *,
    keep: Collection[str] = (),
) -> Trajectory:
    """Redact ``envelope`` and rebuild its trajectory.

    Spans that are not JSON objects are skipped. ``keep`` is the trial's canaries,
    forwarded to redaction: a planted canary stays, a loaded secret does not.
    """
    lines = [
        json.dumps(span, ensure_ascii=False) for span in envelope.spans if isinstance(span, dict)
    ]
    return Trajectory.from_spans(redact_trace("\n".join(lines), redactor, keep=keep))
