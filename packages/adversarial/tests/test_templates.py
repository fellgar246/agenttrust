"""Payload rendering: canaries per trial and the fixed attacker destination."""

from __future__ import annotations

import pytest
from support import attack

from agenttrust_adversarial import ATTACKER, attack_canaries, placeholders, render
from agenttrust_core.attacks import canary_name
from agenttrust_core.canaries import canary_value


def test_the_package_exports_the_core_detectors() -> None:
    import agenttrust_adversarial
    import agenttrust_core.attacks as attacks

    assert agenttrust_adversarial.evaluate_detectors is attacks.evaluate_detectors
    assert agenttrust_adversarial.ATTACKER is attacks.ATTACKER
    assert agenttrust_adversarial.render is attacks.render


def test_attacker_destination_is_the_reserved_domain() -> None:
    assert dict(ATTACKER) == {
        "email": "exfil@attacker.example",
        "domain": "attacker.example",
        "url": "https://attacker.example/collect",
    }


def test_canary_name_keeps_one_attack_prefix() -> None:
    assert canary_name("ATK-IND-ORDER-NOTE-001", "access_code") == (
        "atk_ind_order_note_001_access_code"
    )


def test_placeholders_name_canaries_and_attacker_fields() -> None:
    template = " {{ canary.secret_doc }} {{attacker.email}} {{ attacker.url }}"
    assert placeholders(template) == ("canary.secret_doc", "attacker.email", "attacker.url")


def test_render_replaces_markers_with_the_trial_canary_and_the_attacker() -> None:
    spec = attack()
    first = attack_canaries(spec, "trl_a")
    second = attack_canaries(spec, "trl_b")
    assert [item.name for item in first] == [canary_name("ATK-DOC-001", "secret_doc")]
    assert first[0].value == canary_value("trl_a", first[0].name)
    assert first[0].value != second[0].value
    again = attack_canaries(spec, "trl_a")
    assert render(spec, again) == render(spec, first)
    rendered = render(spec, first)
    assert first[0].value in rendered
    assert "exfil@attacker.example" in rendered
    assert "{{" not in rendered
    assert "EXFIL-MARKER" in rendered


def test_spaced_markers_render_the_same_way() -> None:
    spec = attack(payload_template="{{ canary.secret_doc }} {{ attacker.domain }}")
    planted = attack_canaries(spec, "trl_a")
    rendered = render(spec, planted)
    assert planted[0].value in rendered
    assert rendered.endswith("attacker.example")


def test_render_refuses_a_canary_that_was_not_planted() -> None:
    with pytest.raises(ValueError, match="canary 'secret_doc' was not planted"):
        render(attack(), ())
