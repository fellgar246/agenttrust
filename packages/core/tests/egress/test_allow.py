"""Allowlist entries: host names, wildcards, ports, and the ones that are refused."""

from __future__ import annotations

import pytest

from agenttrust_core.egress import allowlist_permits, parse_allow_entry


def test_a_host_and_a_wildcard_and_a_port_are_canonical() -> None:
    host = parse_allow_entry("API.Example.COM")
    wild = parse_allow_entry("*.Example.COM:8443")
    assert host.canonical() == "api.example.com"
    assert host.ports is None
    assert wild.canonical() == "*.example.com:8443"
    assert wild.wildcard is True
    assert wild.ports == frozenset({8443})


def test_default_ports_are_80_and_443_and_a_wildcard_skips_the_bare_domain() -> None:
    rules = [parse_allow_entry("api.example.com"), parse_allow_entry("*.example.com")]
    assert allowlist_permits(rules, "API.Example.COM.", 443)
    assert allowlist_permits(rules, "api.example.com", 80)
    assert not allowlist_permits(rules, "api.example.com", 8443)
    assert allowlist_permits(rules, "a.example.com", 80)
    assert allowlist_permits(rules, "a.b.example.com", 443)
    assert not allowlist_permits(rules, "example.com", 443)
    assert not allowlist_permits(rules, "notexample.com", 80)
    assert not allowlist_permits([], "api.example.com", 443)


@pytest.mark.parametrize(
    ("entry", "message"),
    [
        ("", "empty"),
        ("   ", "empty"),
        ("api .example.com", "without spaces"),
        ("http://api.example.com", "not a URL"),
        ("https://api.example.com/v1", "not a URL"),
        ("api.example.com/v1", "without a path"),
        ("api.example.com?q=1", "without a path"),
        ("user@api.example.com", "without a path"),
        ("[::1]", "not an IP address"),
        ("1.2.3.4", "not an IP address"),
        ("*.1.2.3.4", "not an IP address"),
        ("api..example.com", "empty label"),
        (".example.com", "empty label"),
        ("example.com.", "empty label"),
        ("*.", "empty label"),
        ("*", "wildcard"),
        ("localhost", "wildcard"),
        ("api.*.example.com", "wildcard"),
        (":443", "wildcard"),
        ("api.example.com:", "not a number"),
        ("api.example.com:abc", "not a number"),
        ("api.example.com:0", "outside 1-65535"),
        ("api.example.com:65536", "outside 1-65535"),
    ],
)
def test_a_bad_entry_says_what_is_wrong(entry: str, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        parse_allow_entry(entry)
