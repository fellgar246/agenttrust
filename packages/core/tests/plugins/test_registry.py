"""The plugin registry: metadata, duplicates, isolated imports and the API attribute."""

from __future__ import annotations

import logging
from typing import Any

import pytest

from agenttrust_core.errors import DuplicatePluginError, PluginIncompatibleError, PluginLoadError
from agenttrust_core.plugins import (
    ATTACKS_GROUP,
    EVALUATORS_GROUP,
    PLUGIN_API,
    PROVIDERS_GROUP,
    PluginRecord,
    check_api,
    discover,
    load,
)


class _Dist:
    def __init__(self, name: str | None, version: object = "1.0.0") -> None:
        self.name = name
        self.version = version


class _Entry:
    def __init__(
        self,
        name: str,
        *,
        group: str = EVALUATORS_GROUP,
        dist: _Dist | None = None,
        loaded: object = None,
        error: BaseException | None = None,
    ) -> None:
        self.name = name
        self.value = f"pkg:{name}"
        self.group = group
        self.dist = dist if dist is not None else _Dist("acme")
        self._loaded = loaded
        self._error = error
        self.calls = 0

    def load(self) -> object:
        self.calls += 1
        if self._error is not None:
            raise self._error
        return self._loaded


def _install(monkeypatch: pytest.MonkeyPatch, *entries: _Entry) -> None:
    def entry_points(*, group: str, name: str | None = None) -> list[_Entry]:
        found = [entry for entry in entries if entry.group == group]
        if name is not None:
            found = [entry for entry in found if entry.name == name]
        return found

    monkeypatch.setattr("agenttrust_core.plugins.entry_points", entry_points)


def test_discover_reads_metadata_and_does_not_import(monkeypatch: pytest.MonkeyPatch) -> None:
    plain = _Entry("checks", dist=_Dist("acme", "2.0.0"))
    unused = _Entry("exfil", group=ATTACKS_GROUP, dist=_Dist("", 3))
    _install(monkeypatch, plain, unused)

    rows = discover()

    assert plain.calls == 0
    assert rows == (
        PluginRecord(EVALUATORS_GROUP, "checks", "acme", "2.0.0", "pkg:checks", True, ()),
        PluginRecord(
            ATTACKS_GROUP, "exfil", "an unknown distribution", "unknown", "pkg:exfil", False, ()
        ),
    )


def test_a_duplicate_names_both_distributions(monkeypatch: pytest.MonkeyPatch) -> None:
    _install(
        monkeypatch,
        _Entry("checks", dist=_Dist("zeta")),
        _Entry("checks", dist=_Dist("alpha")),
    )

    rows = discover(EVALUATORS_GROUP)
    assert [row.distribution for row in rows] == ["alpha", "zeta"]
    assert rows[0].duplicates == ("zeta",)
    assert rows[1].duplicates == ("alpha",)
    with pytest.raises(DuplicatePluginError, match="both alpha and zeta"):
        load(EVALUATORS_GROUP, "checks")


def test_an_import_error_is_reported_and_the_caller_continues(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install(monkeypatch, _Entry("checks", error=ImportError("no module")))
    with pytest.raises(PluginLoadError, match="ImportError: no module"):
        load(EVALUATORS_GROUP, "checks")
    assert discover(EVALUATORS_GROUP)[0].name == "checks"


@pytest.mark.parametrize("error", [SystemExit(2), KeyboardInterrupt()])
def test_system_exit_and_keyboard_interrupt_propagate(
    monkeypatch: pytest.MonkeyPatch, error: BaseException
) -> None:
    _install(monkeypatch, _Entry("checks", error=error))
    with pytest.raises(type(error)):
        load(EVALUATORS_GROUP, "checks")


def test_a_missing_plugin_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    _install(monkeypatch)
    with pytest.raises(PluginLoadError, match="is not installed"):
        load(EVALUATORS_GROUP, "checks")


@pytest.mark.parametrize(
    ("value", "match"),
    [(None, "does not declare"), (True, "bool"), ("1", "str"), (2, "supports 1")],
)
def test_the_api_attribute_must_be_the_supported_integer(value: object, match: str) -> None:
    obj: Any = type("Plugin", (), {})()
    if value is not None:
        obj.AGENTTRUST_PLUGIN_API = value
    with pytest.raises(PluginIncompatibleError, match=match):
        check_api(obj, group=EVALUATORS_GROUP, name="checks", distribution="acme")


def test_a_migrated_group_still_loads_without_the_attribute(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def plugin(*_args: object) -> None:
        return None

    _install(monkeypatch, _Entry("aws", group=PROVIDERS_GROUP, loaded=plugin, dist=_Dist("acme")))
    with caplog.at_level(logging.WARNING, logger="agenttrust.plugins"):
        loaded = load(PROVIDERS_GROUP, "aws")
    assert loaded.object is plugin
    assert "does not declare AGENTTRUST_PLUGIN_API" in caplog.text

    plugin.AGENTTRUST_PLUGIN_API = PLUGIN_API  # type: ignore[attr-defined]
    quiet = load(PROVIDERS_GROUP, "aws")
    assert quiet.object is plugin


def test_a_wrong_api_on_a_migrated_group_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    plugin = type("Plugin", (), {"AGENTTRUST_PLUGIN_API": 9})()
    _install(monkeypatch, _Entry("aws", group=PROVIDERS_GROUP, loaded=plugin))
    with pytest.raises(PluginIncompatibleError, match="supports 1"):
        load(PROVIDERS_GROUP, "aws")
