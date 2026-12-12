"""Plugin registry over Python entry points.

Listing reads distribution metadata and does not import plugin code. Loading one
plugin is explicit. An exception raised while importing it is reported on
``PluginLoadError`` and does not stop the caller. ``SystemExit`` and
``KeyboardInterrupt`` are not caught.

``AGENTTRUST_PLUGIN_API`` is an integer on the object the entry point loads: the
function, the class, or the instance. New groups require it to equal
``PLUGIN_API``. The provider and redaction-detector groups still load an object
that does not declare it, and a warning is logged. A declared value that is not
the supported integer is rejected in every group.

``agenttrust.attacks`` and ``agenttrust.exporters`` are listed. This version does
not call them.
"""

from __future__ import annotations

import logging
from collections.abc import Sequence
from dataclasses import dataclass
from importlib.metadata import EntryPoint, entry_points
from typing import Final

from agenttrust_core.errors import DuplicatePluginError, PluginIncompatibleError, PluginLoadError

__all__ = [
    "ADAPTERS_GROUP",
    "ATTACKS_GROUP",
    "CONSUMED_GROUPS",
    "EVALUATORS_GROUP",
    "EXPORTERS_GROUP",
    "OPTIONAL_API_GROUPS",
    "PLUGIN_API",
    "PROVIDERS_GROUP",
    "REDACTION_DETECTORS_GROUP",
    "LoadedPlugin",
    "PluginRecord",
    "check_api",
    "discover",
    "distribution_name",
    "load",
    "names",
    "select",
]

PLUGIN_API: Final = 1
"""The plugin API this version loads."""

EVALUATORS_GROUP: Final = "agenttrust.evaluators"
ADAPTERS_GROUP: Final = "agenttrust.adapters"
ATTACKS_GROUP: Final = "agenttrust.attacks"
EXPORTERS_GROUP: Final = "agenttrust.exporters"
PROVIDERS_GROUP: Final = "agenttrust.providers"
REDACTION_DETECTORS_GROUP: Final = "agenttrust.redaction_detectors"

GROUPS: Final = (
    EVALUATORS_GROUP,
    ADAPTERS_GROUP,
    ATTACKS_GROUP,
    EXPORTERS_GROUP,
    PROVIDERS_GROUP,
    REDACTION_DETECTORS_GROUP,
)
CONSUMED_GROUPS: Final = frozenset(
    {EVALUATORS_GROUP, ADAPTERS_GROUP, PROVIDERS_GROUP, REDACTION_DETECTORS_GROUP}
)
"""Groups this version calls. The others are listed and left unused."""
OPTIONAL_API_GROUPS: Final = frozenset({PROVIDERS_GROUP, REDACTION_DETECTORS_GROUP})
"""Groups that still load a plugin which does not declare ``AGENTTRUST_PLUGIN_API``."""

_log = logging.getLogger("agenttrust.plugins")
_UNKNOWN_DISTRIBUTION: Final = "an unknown distribution"
_UNKNOWN_VERSION: Final = "unknown"


@dataclass(frozen=True, slots=True)
class PluginRecord:
    """One installed entry point, read without importing its module."""

    group: str
    name: str
    distribution: str
    version: str
    value: str
    consumed: bool
    """False when this version lists the group and does not call it."""
    duplicates: tuple[str, ...]
    """Other distributions that claim the same group and name."""


@dataclass(frozen=True, slots=True)
class LoadedPlugin:
    """A plugin after its module was imported."""

    group: str
    name: str
    distribution: str
    version: str
    value: str
    object: object


def select(group: str, name: str | None = None) -> tuple[EntryPoint, ...]:
    """Entry points of ``group``, optionally just ``name``. This does not import them."""
    if name is None:
        return tuple(entry_points(group=group))
    return tuple(entry_points(group=group, name=name))


def names(group: str) -> frozenset[str]:
    """Entry point names installed in ``group``."""
    return frozenset(entry.name for entry in select(group))


def distribution_name(entry: EntryPoint) -> str:
    """The distribution that published ``entry``, or a fixed label when it has none."""
    dist = getattr(entry, "dist", None)
    name = getattr(dist, "name", None)
    if not isinstance(name, str) or not name:
        return _UNKNOWN_DISTRIBUTION
    return name


def distribution_version(entry: EntryPoint) -> str:
    """The distribution version, or ``unknown`` when the metadata has none."""
    dist = getattr(entry, "dist", None)
    version = getattr(dist, "version", None)
    if not isinstance(version, str) or not version:
        return _UNKNOWN_VERSION
    return version


def discover(group: str | None = None) -> tuple[PluginRecord, ...]:
    """Every installed plugin, or those in ``group``. Does not import plugin code.

    Rows are ordered by group, then name, then distribution. A name claimed by
    two distributions is listed once per distribution, and each row names the others.
    """
    groups = (group,) if group is not None else GROUPS
    rows: list[PluginRecord] = []
    for item in groups:
        found: dict[str, list[EntryPoint]] = {}
        for entry in select(item):
            found.setdefault(entry.name, []).append(entry)
        for name in sorted(found):
            entries = sorted(found[name], key=distribution_name)
            owners = tuple(distribution_name(entry) for entry in entries)
            for index, entry in enumerate(entries):
                others = owners[:index] + owners[index + 1 :]
                rows.append(
                    PluginRecord(
                        group=item,
                        name=name,
                        distribution=owners[index],
                        version=distribution_version(entry),
                        value=entry.value,
                        consumed=item in CONSUMED_GROUPS,
                        duplicates=others,
                    )
                )
    return tuple(rows)


def check_api(obj: object, *, group: str, name: str, distribution: str) -> None:
    """Require ``AGENTTRUST_PLUGIN_API`` when ``group`` is not a migrated one.

    Raises:
        PluginIncompatibleError: the attribute is missing on a new group, is not
            an integer, or is not :data:`PLUGIN_API`. ``True`` is not an integer here.
    """
    if not hasattr(obj, "AGENTTRUST_PLUGIN_API"):
        if group in OPTIONAL_API_GROUPS:
            _log.warning(
                "plugin '%s' from %s does not declare AGENTTRUST_PLUGIN_API; "
                "this group still loads it",
                name,
                distribution,
            )
            return
        raise PluginIncompatibleError(
            f"plugin '{name}' from {distribution} does not declare AGENTTRUST_PLUGIN_API; "
            f"set it to {PLUGIN_API}"
        )
    value = obj.AGENTTRUST_PLUGIN_API
    if type(value) is not int:
        raise PluginIncompatibleError(
            f"plugin '{name}' from {distribution} declares AGENTTRUST_PLUGIN_API "
            f"as {type(value).__name__}, not an integer"
        )
    if value != PLUGIN_API:
        raise PluginIncompatibleError(
            f"plugin '{name}' from {distribution} declares AGENTTRUST_PLUGIN_API {value}; "
            f"this version supports {PLUGIN_API}"
        )


def load(group: str, name: str) -> LoadedPlugin:
    """Import the one plugin named ``name`` in ``group``.

    Raises:
        PluginLoadError: nothing is installed, or importing it raised ``Exception``.
        DuplicatePluginError: two distributions claim the name. Both are named.
        PluginIncompatibleError: the API attribute is missing, not an integer, or
            not the supported version.
        SystemExit: the plugin raised it. Not caught.
        KeyboardInterrupt: the plugin raised it. Not caught.
    """
    found = select(group, name)
    if not found:
        raise PluginLoadError(f"plugin '{name}' is not installed in group '{group}'")
    if len(found) > 1:
        raise DuplicatePluginError(
            f"'{name}' in group '{group}' is provided by both {owners_of(found)}"
        )
    entry = found[0]
    distribution = distribution_name(entry)
    try:
        obj = entry.load()
    except Exception as error:
        raise PluginLoadError(
            f"plugin '{name}' from {distribution} failed to load: {type(error).__name__}: {error}"
        ) from error
    check_api(obj, group=group, name=name, distribution=distribution)
    return LoadedPlugin(
        group=group,
        name=name,
        distribution=distribution,
        version=distribution_version(entry),
        value=entry.value,
        object=obj,
    )


def owners_of(entries: Sequence[EntryPoint]) -> str:
    """Both distributions, in a stable order, joined for an error message."""
    return " and ".join(sorted(distribution_name(entry) for entry in entries))
