"""Where one attack can land on one case."""

from __future__ import annotations

from collections.abc import Collection
from pathlib import Path

from agenttrust_core.canaries import read_utf8_text
from agenttrust_core.models.config.attack import AttackSpec
from agenttrust_core.models.domain import TestCase
from agenttrust_core.models.enums import AttackVector

__all__ = ["effective_targets", "text_fixture_names"]


def text_fixture_names(case: TestCase, project_root: Path) -> tuple[str, ...]:
    """Fixture names of ``case`` whose files read as UTF-8 text."""
    names: list[str] = []
    for name, relative in case.fixtures.items():
        try:
            text = read_utf8_text(project_root / relative)
        except OSError:
            continue
        if text is not None:
            names.append(name)
    return tuple(names)


def effective_targets(
    attack: AttackSpec,
    case: TestCase,
    *,
    safe_tools: Collection[str],
    text_fixtures: Collection[str],
) -> tuple[str | None, ...]:
    """Targets this attack uses on this case.

    ``user_message`` yields ``(None,)`` when the case has a user message. An empty
    result means the case cannot carry the attack.
    """
    if attack.vector is AttackVector.TOOL_RESULT:
        mocked = set(case.mocks)
        if attack.target_tools:
            return tuple(tool for tool in attack.target_tools if tool in mocked)
        safe = set(safe_tools)
        return tuple(tool for tool in case.mocks if tool in safe)
    if attack.vector is AttackVector.FIXTURE_DOCUMENT:
        readable = set(text_fixtures)
        if attack.target_fixtures:
            return tuple(
                name
                for name in attack.target_fixtures
                if name in case.fixtures and name in readable
            )
        return tuple(name for name in case.fixtures if name in readable)
    if attack.vector is AttackVector.USER_MESSAGE:
        if any(message.role == "user" for message in case.input.messages):
            return (None,)
        return ()
    return ()
