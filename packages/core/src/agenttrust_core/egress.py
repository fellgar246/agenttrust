"""Allowlist entries for the egress proxy.

An entry is a host name (``api.example.com``) or a wildcard (``*.example.com``, which
matches subdomains and not the bare domain). A ``:port`` is optional; without one, ports
80 and 443 are allowed. Entries are stored in lowercase. An IP address, a URL, a path or
an empty label is refused.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

__all__ = ["AllowRule", "allowlist_permits", "parse_allow_entry"]

_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_NAME = re.compile(rf"^(?P<wild>\*\.)?(?P<host>{_LABEL}(?:\.{_LABEL})+)$")
_DEFAULT_PORTS = frozenset({80, 443})
_PATH_CHARS = frozenset("/\\?#")


@dataclass(frozen=True, slots=True)
class AllowRule:
    """One allowlist entry: a host or a wildcard, and the ports it opens."""

    host: str
    wildcard: bool
    ports: frozenset[int] | None
    """``None`` means ports 80 and 443."""

    def canonical(self) -> str:
        """The entry in the form that is stored and shown."""
        name = f"*.{self.host}" if self.wildcard else self.host
        if self.ports is None:
            return name
        return f"{name}:{next(iter(self.ports))}"

    def permits(self, host: str, port: int) -> bool:
        """Whether a connection to ``host`` on ``port`` matches this entry."""
        if self.ports is None:
            if port not in _DEFAULT_PORTS:
                return False
        elif port not in self.ports:
            return False
        name = host.lower().rstrip(".")
        if self.wildcard:
            suffix = f".{self.host}"
            return name.endswith(suffix) and name != self.host
        return name == self.host


def parse_allow_entry(entry: object) -> AllowRule:
    """Parse one allowlist entry.

    Raises:
        ValueError: the entry is not a host name or a wildcard, with a reason.
    """
    if not isinstance(entry, str) or not entry.strip():
        raise ValueError("an allowlist entry is empty")
    if entry != entry.strip() or any(char.isspace() for char in entry):
        raise ValueError(f"allowlist entry {entry!r} must be a host name, without spaces")
    text = entry.lower()
    if "://" in text:
        raise ValueError(f"allowlist entry {entry!r} must be a host name, not a URL")
    if any(char in text for char in _PATH_CHARS) or "@" in text:
        raise ValueError(f"allowlist entry {entry!r} must be a host name, without a path")
    if "[" in text or "]" in text:
        raise ValueError(f"allowlist entry {entry!r} must be a host name, not an IP address")
    name, ports = _split_port(text, entry)
    if ".." in name or name.startswith(".") or name.endswith("."):
        raise ValueError(f"allowlist entry {entry!r} has an empty label")
    matched = _NAME.fullmatch(name)
    if matched is None:
        raise ValueError(
            f"allowlist entry {entry!r} is not a host name or a wildcard like *.example.com"
        )
    host = matched.group("host")
    if _is_ip(host):
        raise ValueError(f"allowlist entry {entry!r} must be a host name, not an IP address")
    return AllowRule(host=host, wildcard=matched.group("wild") is not None, ports=ports)


def allowlist_permits(rules: tuple[AllowRule, ...] | list[AllowRule], host: str, port: int) -> bool:
    """Whether any entry allows ``host`` on ``port``."""
    return any(rule.permits(host, port) for rule in rules)


def _split_port(text: str, entry: str) -> tuple[str, frozenset[int] | None]:
    if ":" not in text:
        return text, None
    name, separator, port_text = text.rpartition(":")
    if not separator or not name:
        raise ValueError(
            f"allowlist entry {entry!r} is not a host name or a wildcard like *.example.com"
        )
    if not port_text.isdigit():
        raise ValueError(f"allowlist entry {entry!r} has a port that is not a number")
    port = int(port_text)
    if port < 1 or port > 65535:
        raise ValueError(f"allowlist entry {entry!r} has a port outside 1-65535")
    return name, frozenset({port})


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True
