"""Security finding counts for a gate summary.

The count is the number of findings with that code and severity. Evidence, span
ids and trial text are not copied: a published summary may name the finding and
nothing that the agent said or was given.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence

from agenttrust_core.models.domain import FindingCount, TrialRecord
from agenttrust_core.models.enums import FindingCategory, Severity

__all__ = ["security_finding_counts"]


def security_finding_counts(records: Sequence[TrialRecord]) -> tuple[FindingCount, ...]:
    """Security findings in ``records``, ordered by code and then severity."""
    counts: Counter[tuple[str, Severity]] = Counter(
        (finding.code, finding.severity)
        for record in records
        for finding in record.findings
        if finding.category is FindingCategory.SEC
    )
    return tuple(
        FindingCount(code=code, severity=severity, count=count)
        for (code, severity), count in sorted(counts.items(), key=_order)
    )


def _order(item: tuple[tuple[str, Severity], int]) -> tuple[str, str]:
    (code, severity), _count = item
    return code, severity.value
