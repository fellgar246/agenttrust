"""Project redaction: patterns, entropy, the two PII detectors and an entry point."""

from __future__ import annotations

import json

import fake_keys
import pytest
from project_files import MANIFEST, ProjectFactory

from agenttrust_core.config import LoadOptions, load_project_or_raise
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.errors import DuplicatePluginError, PluginLoadError
from agenttrust_core.models.config import PiiKind, RedactionConfig, RedactionPattern
from agenttrust_core.models.execution import CANARY_PREFIX
from agenttrust_core.redaction import REDACTED, REDACTED_ENTROPY, LayeredRedactor, Redactor
from agenttrust_core.redaction.detectors import (
    REDACTION_DETECTORS_ENTRY_POINT_GROUP,
    DetectorNotInstalledError,
    DetectorWithoutFindError,
    installed_detectors,
    load_detectors,
)
from agenttrust_core.redaction.project import redactor_for

_CARD = "4242424242424242"
_NOT_A_CARD = "4242424242424241"
_DOUBLED_CARD = "5555555555554444"  # doubling a 5 gives 10: the Luhn sum subtracts 9


def _project(make_project: ProjectFactory, config: RedactionConfig) -> LoadedProject:
    root = make_project({"agenttrust.yaml": MANIFEST})
    loaded = load_project_or_raise(root, LoadOptions(environ={}, dotenv=False))
    return loaded.model_copy(
        update={"manifest": loaded.manifest.model_copy(update={"redaction": config})}
    )


def test_a_pattern_uses_its_name_as_the_marker(make_project: ProjectFactory) -> None:
    project = _project(
        make_project,
        RedactionConfig(
            entropy=False,
            patterns=(RedactionPattern(name="internal-token", regex=r"itk_[A-Za-z0-9]{8}"),),
        ),
    )
    redacted = redactor_for(project).redact_json({"note": "itk_abcdefgh"})
    assert redacted == {"note": "[REDACTED:internal-token]"}


def test_entropy_off_keeps_a_random_token_and_still_redacts_a_known_key(
    make_project: ProjectFactory,
) -> None:
    project = _project(make_project, RedactionConfig(entropy=False))
    redacted = redactor_for(project).redact_json(
        {"token": fake_keys.RANDOM_TOKEN, "key": fake_keys.OPENAI}
    )
    rendered = json.dumps(redacted)
    assert fake_keys.RANDOM_TOKEN in rendered
    assert fake_keys.OPENAI not in rendered
    assert REDACTED in rendered


def test_credit_card_redacts_a_luhn_valid_number_only(make_project: ProjectFactory) -> None:
    project = _project(make_project, RedactionConfig(entropy=False, pii=(PiiKind.CREDIT_CARD,)))
    redactor = redactor_for(project)
    assert redactor.redact(_CARD, payload=True) == "[REDACTED:credit_card]"
    assert redactor.redact(
        f"{_CARD[:4]} {_CARD[4:8]} {_CARD[8:12]} {_CARD[12:]}", payload=True
    ) == ("[REDACTED:credit_card]")
    assert redactor.redact(_NOT_A_CARD, payload=True) == _NOT_A_CARD
    assert redactor.redact(_DOUBLED_CARD, payload=True) == "[REDACTED:credit_card]"


def test_ssn_redacts_only_numbers_that_can_be_issued(make_project: ProjectFactory) -> None:
    project = _project(make_project, RedactionConfig(entropy=False, pii=(PiiKind.SSN,)))
    redactor = redactor_for(project)
    assert redactor.redact("ssn 123-45-6789.", payload=True) == "ssn [REDACTED:ssn]."
    for never_issued in ("000-12-3456", "666-12-3456", "912-34-5678", "123-00-4567"):
        assert redactor.redact(never_issued, payload=True) == never_issued
    assert redactor.redact("ssn 123-45-6789", payload=False) == "ssn 123-45-6789"


def test_email_is_off_unless_the_project_opts_in(make_project: ProjectFactory) -> None:
    address = "ada@example.com"
    off = redactor_for(_project(make_project, RedactionConfig(entropy=False)))
    assert address in str(off.redact(f"write {address} please", payload=True))
    on = redactor_for(_project(make_project, RedactionConfig(entropy=False, pii=(PiiKind.EMAIL,))))
    assert on.redact(f"write {address} please", payload=True) == "write [REDACTED:email] please"


def test_a_log_line_gets_patterns_and_not_entropy_or_pii() -> None:
    redactor = LayeredRedactor(Redactor())
    redactor.use(
        RedactionConfig(
            entropy=True,
            pii=(PiiKind.EMAIL, PiiKind.CREDIT_CARD),
            patterns=(RedactionPattern(name="internal-token", regex=r"itk_[A-Za-z0-9]{8}"),),
        )
    )
    line = redactor.redact(
        f"itk_abcdefgh ada@example.com {_CARD} {fake_keys.RANDOM_TOKEN}", payload=False
    )
    assert "[REDACTED:internal-token]" in line
    assert "itk_abcdefgh" not in line
    assert "ada@example.com" in line
    assert _CARD in line
    assert fake_keys.RANDOM_TOKEN in line
    assert REDACTED_ENTROPY not in line


def test_an_external_detector_redacts_the_ranges_it_returns(
    make_project: ProjectFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    class _Finder:
        def find(self, text: str) -> tuple[tuple[int, int], ...]:
            start = text.find("MARKER")
            return () if start < 0 else ((start, start + len("MARKER")),)

    class _Entry:
        name = "acme"

        def load(self) -> _Finder:
            return _Finder()

    def entries(**kwargs: object) -> tuple[_Entry, ...]:
        if kwargs.get("group") != REDACTION_DETECTORS_ENTRY_POINT_GROUP:
            return ()
        if kwargs.get("name") not in (None, "acme"):
            return ()
        return (_Entry(),)

    monkeypatch.setattr("agenttrust_core.plugins.entry_points", entries)
    project = _project(make_project, RedactionConfig(entropy=False, detectors=("acme",)))
    assert redactor_for(project).redact("xx MARKERyy", payload=True) == "xx [REDACTED:acme]yy"


def test_a_pattern_does_not_redact_a_canary(make_project: ProjectFactory) -> None:
    canary = CANARY_PREFIX + "0123456789abcdef0123"
    project = _project(
        make_project,
        RedactionConfig(
            entropy=False,
            patterns=(RedactionPattern(name="canary-shape", regex=r"AT-CANARY-[0-9a-fA-F]{20}"),),
        ),
    )
    assert redactor_for(project).redact(canary, payload=True) == canary


def test_a_detector_that_raises_propagates(
    make_project: ProjectFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    class _Boom:
        def find(self, text: str) -> tuple[tuple[int, int], ...]:
            raise RuntimeError("detector failed")

    class _Entry:
        name = "boom"

        def load(self) -> _Boom:
            return _Boom()

    def entries(**kwargs: object) -> tuple[_Entry, ...]:
        if kwargs.get("group") != REDACTION_DETECTORS_ENTRY_POINT_GROUP:
            return ()
        if kwargs.get("name") not in (None, "boom"):
            return ()
        return (_Entry(),)

    monkeypatch.setattr("agenttrust_core.plugins.entry_points", entries)
    project = _project(make_project, RedactionConfig(detectors=("boom",)))
    with pytest.raises(RuntimeError, match="detector failed"):
        redactor_for(project).redact("payload", payload=True)


def _install(monkeypatch: pytest.MonkeyPatch, **detectors: object) -> None:
    class _Entry:
        def __init__(self, name: str, loaded: object) -> None:
            self.name = name
            self._loaded = loaded

        def load(self) -> object:
            return self._loaded

    def entries(**kwargs: object) -> tuple[_Entry, ...]:
        if kwargs.get("group") != REDACTION_DETECTORS_ENTRY_POINT_GROUP:
            return ()
        wanted = kwargs.get("name")
        return tuple(
            _Entry(name, loaded) for name, loaded in detectors.items() if wanted in (None, name)
        )

    monkeypatch.setattr("agenttrust_core.plugins.entry_points", entries)


def test_a_detector_class_is_built_and_an_empty_range_is_ignored(
    make_project: ProjectFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    class _Word:
        def find(self, text: str) -> tuple[tuple[int, int], ...]:
            start = text.find("SECRET")
            return ((0, 0), (start, start + len("SECRET")))

    _install(monkeypatch, word=_Word)
    project = _project(make_project, RedactionConfig(entropy=False, detectors=("word",)))
    assert redactor_for(project).redact("ab SECRET cd", payload=True) == "ab [REDACTED:word] cd"


def test_a_missing_or_unusable_detector_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    _install(monkeypatch, acme=object(), zeta=object())
    assert installed_detectors() == ("acme", "zeta")
    with pytest.raises(DetectorNotInstalledError) as missing:
        load_detectors(("absent",))
    assert missing.value.name == "absent"
    with pytest.raises(DetectorWithoutFindError, match="detector 'acme' has no find") as unusable:
        load_detectors(("acme",))
    assert isinstance(unusable.value, TypeError)
    assert unusable.value.name == "acme"


def test_a_duplicate_or_broken_detector_names_its_distribution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Entry:
        def __init__(self, loaded: object, dist: str) -> None:
            self.name = "acme"
            self._loaded = loaded
            self.dist = type("Dist", (), {"name": dist, "version": "1"})()

        def load(self) -> object:
            if isinstance(self._loaded, BaseException):
                raise self._loaded
            return self._loaded

    found: tuple[_Entry, ...] = (_Entry(object(), "left"), _Entry(object(), "right"))

    def entries(**kwargs: object) -> tuple[_Entry, ...]:
        if kwargs.get("group") != REDACTION_DETECTORS_ENTRY_POINT_GROUP:
            return ()
        if kwargs.get("name") not in (None, "acme"):
            return ()
        return found

    monkeypatch.setattr("agenttrust_core.plugins.entry_points", entries)
    with pytest.raises(DuplicatePluginError, match="both left and right"):
        load_detectors(("acme",))

    found = (_Entry(ImportError("missing"), "left"),)
    with pytest.raises(PluginLoadError, match="ImportError: missing"):
        load_detectors(("acme",))
