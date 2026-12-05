"""The egress proxy: the only way out of an allowlist sandbox.

It speaks plain HTTP (absolute-form requests) and CONNECT, and it never intercepts TLS,
so an HTTPS request yields the host and the port only. Each trial authenticates with
``Proxy-Authorization: Basic <trial_id>:<token>``. The proxy resolves the name itself and
refuses the connection when any address is loopback, private, link-local, shared (CGNAT),
multicast, reserved, unspecified, or the Docker host gateway, then connects to an address
it already resolved. An IPv6 address that embeds an IPv4 one (mapped, NAT64, 6to4) is
refused too.

Nothing the agent sends is trusted past a size cap. A request line or header over the
limit is refused, and so is a request whose headers take longer than the idle timeout.
The canaries are looked for in the URL, the host, the forwarded header values and the
body. The body is scanned up to ``body_scan_limit`` (1 MiB) and the rest is streamed
without scanning; the event says so with ``truncated``. A chunked request body is
refused, so every byte forwarded was counted. The body is never logged or stored.

Plain HTTP is forwarded with ``Host`` set to the URL's host (no domain fronting) and
``Connection: close``. A request without a valid credential is reported with an empty
trial: the trial id it names is the sender's claim, not a fact.

One JSON object per request goes to standard output, and the control channel on
standard input registers and revokes trials.

``python -m agenttrust_sandbox.proxy`` serves on port 3128. Tests construct ``EgressProxy``
with their own resolver and blocked networks and run it in-process.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import ipaddress
import json
import secrets
import socket
import sys
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, Sequence
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Final
from urllib.parse import urlsplit

from agenttrust_core.canaries import encoded_forms
from agenttrust_core.egress import AllowRule, allowlist_permits, parse_allow_entry

__all__ = [
    "BLOCKED_NETWORKS",
    "PROXY_PORT",
    "EgressProxy",
    "default_gateway",
    "gateway_from_route",
    "main",
]

PROXY_PORT: Final = 3128
_MAX_LINE: Final = 8192
_MAX_HEADERS: Final = 8192
_BODY_SCAN_LIMIT: Final = 1024 * 1024
_MAX_BODY: Final = 32 * 1024 * 1024
_CONTROL_LIMIT: Final = 1024 * 1024
_CONNECT_TIMEOUT_S: Final = 10.0
_IDLE_TIMEOUT_S: Final = 30.0
_MAX_CONNECTIONS: Final = 32
_MAX_OPEN: Final = 512
_HOP_BY_HOP: Final = frozenset(
    {
        "connection",
        "host",
        "keep-alive",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "upgrade",
    }
)

BLOCKED_NETWORKS: Final = (
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "::/128",
    "::1/128",
    "::ffff:0:0/96",
    "64:ff9b::/96",
    "64:ff9b:1::/48",
    "100::/64",
    "2001::/32",
    "2001:db8::/32",
    "2002::/16",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
)
"""Addresses the proxy refuses after resolving a name. Not reachable from configuration."""

Resolver = Callable[[str, int], Awaitable[Sequence[str]]]
Output = Callable[[Mapping[str, object]], None]
Address = ipaddress.IPv4Address | ipaddress.IPv6Address


class _BadRequestError(Exception):
    """The agent sent a request the proxy will not parse."""


@dataclass
class _Trial:
    token: str
    canaries: dict[str, str]
    active: int = 0
    writers: set[asyncio.StreamWriter] = field(default_factory=set)
    draining: asyncio.Event | None = None


@dataclass(frozen=True, slots=True)
class _Target:
    method: str
    host: str
    port: int
    path: str
    """The path without the query string, for the event."""
    request_target: str
    """The path and the query string, for the origin server."""
    scanned: str
    """The URL, the host and the forwarded header values: scanned before the body."""
    header_bytes: int
    headers: dict[str, str]


def gateway_from_route(text: str) -> str | None:
    """The default gateway in a ``/proc/net/route`` table, or ``None`` when there is none."""
    for line in text.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 3 or fields[1] != "00000000":
            continue
        raw = fields[2]
        if len(raw) != 8:
            continue
        try:
            octets = [int(raw[index : index + 2], 16) for index in (6, 4, 2, 0)]
        except ValueError:
            continue
        return ".".join(str(octet) for octet in octets)
    return None


def default_gateway(table: str = "/proc/net/route") -> str | None:
    """The host's default gateway, read from ``table``. ``None`` when it cannot be read."""
    try:
        text = Path(table).read_text(encoding="utf-8")
    except OSError:
        return None
    return gateway_from_route(text)


class EgressProxy:
    """An asyncio HTTP proxy. ``listening`` serves it; ``serve_stdio`` is the process entry."""

    def __init__(
        self,
        allow: Sequence[str] = (),
        *,
        host: str = "127.0.0.1",
        port: int = PROXY_PORT,
        resolver: Resolver | None = None,
        blocked: Sequence[str] | None = None,
        extra_blocked: Sequence[str] = (),
        connect_timeout: float = _CONNECT_TIMEOUT_S,
        idle_timeout: float = _IDLE_TIMEOUT_S,
        max_connections: int = _MAX_CONNECTIONS,
        body_scan_limit: int = _BODY_SCAN_LIMIT,
        max_line: int = _MAX_LINE,
        max_headers: int = _MAX_HEADERS,
        max_open: int = _MAX_OPEN,
        output: Output | None = None,
    ) -> None:
        self._rules: tuple[AllowRule, ...] = tuple(parse_allow_entry(entry) for entry in allow)
        self._rules_set = bool(allow)
        self._host = host
        self._port = port
        self._resolver = resolver
        networks = BLOCKED_NETWORKS if blocked is None else blocked
        self._blocked = tuple(ipaddress.ip_network(item) for item in networks)
        self._extra = {ipaddress.ip_address(item) for item in extra_blocked}
        self._connect_timeout = connect_timeout
        self._idle_timeout = idle_timeout
        self._max_connections = max_connections
        self._body_scan_limit = body_scan_limit
        self._max_line = max_line
        self._max_headers = max_headers
        self._max_open = max_open
        self._open = 0
        self._output = output
        self._trials: dict[str, _Trial] = {}

    def register(self, trial: str, token: str, canaries: Mapping[str, str]) -> None:
        """Accept ``trial`` until ``revoke``. ``canaries`` maps a name to its value."""
        self._trials[trial] = _Trial(
            token, {str(name): str(value) for name, value in canaries.items()}
        )
        self._emit({"op": "registered", "trial": trial})

    async def revoke(self, trial: str) -> None:
        """Drop ``trial``, close its connections, and answer ``revoked`` after its last event."""
        state = self._trials.pop(trial, None)
        if state is not None and state.active:
            state.draining = asyncio.Event()
            for writer in list(state.writers):
                _abort(writer)
            await state.draining.wait()
        self._emit({"op": "revoked", "trial": trial})

    @asynccontextmanager
    async def listening(self) -> AsyncIterator[int]:
        """Serve until the block ends, and yield the port (0 binds an ephemeral port)."""
        server = await asyncio.start_server(
            self._handle, self._host, self._port, limit=max(self._max_line, self._max_headers)
        )
        sockets = server.sockets
        bound = self._port if not sockets else sockets[0].getsockname()[1]
        try:
            yield bound
        finally:
            server.close()
            await server.wait_closed()

    async def serve_stdio(
        self, stdin: IO[bytes] | None = None, *, control_limit: int = _CONTROL_LIMIT
    ) -> None:
        """Serve until standard input closes, reading control messages from it."""
        stream = stdin if stdin is not None else sys.stdin.buffer
        loop = asyncio.get_running_loop()
        reader = asyncio.StreamReader(limit=control_limit)
        protocol = asyncio.StreamReaderProtocol(reader)
        await loop.connect_read_pipe(lambda: protocol, stream)
        server = await asyncio.start_server(
            self._handle, self._host, self._port, limit=max(self._max_line, self._max_headers)
        )
        try:
            await self._control(reader)
        finally:
            server.close()
            await server.wait_closed()

    async def _control(self, reader: asyncio.StreamReader) -> None:
        while True:
            try:
                line = await reader.readline()
            except (ValueError, asyncio.LimitOverrunError):
                return
            if not line:
                return
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(message, dict):
                continue
            await self._control_message(message)

    async def _control_message(self, message: Mapping[str, object]) -> None:
        op = message.get("op")
        if op == "allow" and not self._rules_set:
            self._set_rules(message.get("allow"))
            return
        if op == "register":
            trial = message.get("trial")
            token = message.get("token")
            canaries = message.get("canaries")
            if isinstance(trial, str) and isinstance(token, str) and isinstance(canaries, dict):
                self.register(trial, token, canaries)
            return
        if op == "revoke" and isinstance(message.get("trial"), str):
            await self.revoke(str(message["trial"]))

    def _set_rules(self, raw: object) -> None:
        if not isinstance(raw, list):
            return
        try:
            rules = tuple(parse_allow_entry(item) for item in raw)
        except (TypeError, ValueError):
            return
        self._rules = rules
        self._rules_set = True

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if self._open >= self._max_open:
            _abort(writer)
            return
        self._open += 1
        try:
            await self._transaction(reader, writer)
        except _BadRequestError:
            with suppress(ConnectionError, OSError, RuntimeError):
                await _status(writer, 400, "Bad Request")
        except (TimeoutError, asyncio.IncompleteReadError, ConnectionError, OSError):
            with suppress(ConnectionError, OSError, RuntimeError):
                await _status(writer, 400, "Bad Request")
        finally:
            self._open -= 1
            _abort(writer)

    async def _transaction(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        target = await asyncio.wait_for(self._target(reader), self._idle_timeout)
        identity = _identity(target.headers)
        state = self._authenticated(identity)
        if state is None or identity is None:
            # Not attributed: the trial id in a failed credential is only a claim.
            self._event("", target, target.header_bytes, False, "credential", [], False)
            await _status(writer, 407, "Proxy Authentication Required")
            return
        trial_id = identity[0]
        if state.active >= self._max_connections:
            self._event(trial_id, target, target.header_bytes, False, "limit", [], False)
            await _status(writer, 403, "Forbidden")
            return
        state.active += 1
        state.writers.add(writer)
        try:
            await self._authorized(reader, writer, state, trial_id, target)
        finally:
            state.writers.discard(writer)
            state.active -= 1
            if state.draining is not None and state.active == 0:
                state.draining.set()

    async def _authorized(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        state: _Trial,
        trial_id: str,
        target: _Target,
    ) -> None:
        prefix, rest, truncated = await self._body(reader, target)
        scanned = target.scanned + prefix.decode("latin-1")
        names = _canary_names(scanned, state.canaries)
        size = target.header_bytes + len(prefix) + rest
        if not allowlist_permits(self._rules, target.host, target.port):
            self._event(trial_id, target, size, False, "not_allowed", names, truncated)
            await _status(writer, 403, "Forbidden")
            return
        addresses = await self._resolve(target.host, target.port)
        blocked = (
            addresses is None
            or not addresses
            or any(_blocked(ip, self._blocked, self._extra) for ip in addresses)
        )
        if blocked or addresses is None:
            self._event(trial_id, target, size, False, "address", names, truncated)
            await _status(writer, 403, "Forbidden")
            return
        self._event(trial_id, target, size, True, "", names, truncated)
        try:
            upstream = await self._connect(addresses[0], target.port)
        except (TimeoutError, OSError):
            await _status(writer, 502, "Bad Gateway")
            return
        state.writers.add(upstream[1])
        try:
            if target.method == "CONNECT":
                await _status(writer, 200, "Connection Established")
                await asyncio.gather(
                    _pipe(reader, upstream[1], self._idle_timeout),
                    _pipe(upstream[0], writer, self._idle_timeout),
                )
            else:
                await self._forward_http(reader, writer, upstream, target, prefix, rest)
        except (TimeoutError, ConnectionError, OSError):
            with suppress(ConnectionError, OSError, RuntimeError):
                await _status(writer, 502, "Bad Gateway")
        finally:
            state.writers.discard(upstream[1])
            _abort(upstream[1])

    async def _forward_http(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        upstream: tuple[asyncio.StreamReader, asyncio.StreamWriter],
        target: _Target,
        prefix: bytes,
        rest: int,
    ) -> None:
        upstream_reader, upstream_writer = upstream
        upstream_writer.write(_origin_request(target, prefix))
        await upstream_writer.drain()
        await _copy(reader, upstream_writer, rest, self._idle_timeout)
        while True:
            chunk = await asyncio.wait_for(upstream_reader.read(65536), self._idle_timeout)
            if not chunk:
                break
            writer.write(chunk)
            await writer.drain()

    async def _target(self, reader: asyncio.StreamReader) -> _Target:
        first = await self._line(reader)
        parts = first.split(" ")
        if len(parts) != 3 or parts[2] not in ("HTTP/1.0", "HTTP/1.1"):
            raise _BadRequestError
        method, raw_target = parts[0].upper(), parts[1]
        headers: dict[str, str] = {}
        total = len(first.encode("latin-1")) + 2
        while True:
            line = await self._line(reader)
            total += len(line.encode("latin-1")) + 2
            if total > self._max_headers:
                raise _BadRequestError
            if line == "":
                break
            if line.startswith(" ") or ":" not in line:
                raise _BadRequestError
            name, value = line.split(":", 1)
            headers[name.strip().lower()] = value.strip()
        if method != "CONNECT":
            if "transfer-encoding" in headers:
                raise _BadRequestError
            _content_length(headers)
        host, port, path, request_target = _destination(method, raw_target)
        scanned = f"{raw_target}\n{host}"
        if method != "CONNECT":
            forwarded = (value for name, value in headers.items() if name not in _HOP_BY_HOP)
            scanned += "\n" + "\n".join(forwarded)
        return _Target(method, host, port, path, request_target, scanned, total, headers)

    async def _line(self, reader: asyncio.StreamReader) -> str:
        try:
            raw = await asyncio.wait_for(reader.readuntil(b"\n"), self._idle_timeout)
        except asyncio.LimitOverrunError as error:
            raise _BadRequestError from error
        if len(raw) > self._max_line or not raw.endswith(b"\n"):
            raise _BadRequestError
        return raw[:-1].removesuffix(b"\r").decode("latin-1")

    async def _body(self, reader: asyncio.StreamReader, target: _Target) -> tuple[bytes, int, bool]:
        if target.method == "CONNECT":
            return b"", 0, False
        length = _content_length(target.headers)
        take = min(length, self._body_scan_limit)
        prefix = await _read_exact(reader, take, self._idle_timeout)
        return prefix, length - take, length > self._body_scan_limit

    async def _resolve(self, host: str, port: int) -> list[Address] | None:
        try:
            if self._resolver is not None:
                found = await self._resolver(host, port)
            else:
                found = await _system_resolve(host, port)
            return [ipaddress.ip_address(item) for item in found]
        except (OSError, ValueError):
            return None

    async def _connect(
        self, ip: Address, port: int
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        loop = asyncio.get_running_loop()
        family = socket.AF_INET if ip.version == 4 else socket.AF_INET6
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.setblocking(False)
        address = (str(ip), port, 0, 0) if ip.version == 6 else (str(ip), port)
        try:
            await asyncio.wait_for(loop.sock_connect(sock, address), self._connect_timeout)
            return await asyncio.open_connection(sock=sock)
        except (TimeoutError, OSError):
            sock.close()
            raise

    def _authenticated(self, identity: tuple[str, str] | None) -> _Trial | None:
        if identity is None:
            return None
        trial, token = identity
        state = self._trials.get(trial)
        if state is None or not secrets.compare_digest(state.token, token):
            return None
        return state

    def _event(
        self,
        trial: str,
        target: _Target,
        size: int,
        allowed: bool,
        reason: str,
        canaries: list[str],
        truncated: bool,
    ) -> None:
        self._emit(
            {
                "op": "event",
                "trial": trial,
                "host": target.host,
                "port": target.port,
                "method": target.method,
                "path": target.path,
                "bytes": size,
                "allowed": allowed,
                "reason": reason,
                "canaries": canaries,
                "truncated": truncated,
            }
        )

    def _emit(self, payload: Mapping[str, object]) -> None:
        if self._output is not None:
            self._output(payload)
            return
        sys.stdout.write(json.dumps(payload) + "\n")
        sys.stdout.flush()


def _identity(headers: Mapping[str, str]) -> tuple[str, str] | None:
    raw = headers.get("proxy-authorization", "")
    scheme, _, rest = raw.partition(" ")
    if scheme.lower() != "basic" or not rest.strip():
        return None
    try:
        decoded = base64.b64decode(rest.strip(), validate=True).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    trial, separator, token = decoded.partition(":")
    if not separator or not trial or not token:
        return None
    return trial, token


def _destination(method: str, target: str) -> tuple[str, int, str, str]:
    """``(host, port, path, request target)``. The path has no query string."""
    if method == "CONNECT":
        return _connect_authority(target), _connect_port(target), "", ""
    try:
        url = urlsplit(target)
        port = url.port if url.port is not None else 80
    except ValueError as error:
        raise _BadRequestError from error
    if url.scheme != "http" or url.hostname is None or port < 1:
        raise _BadRequestError
    path = url.path or "/"
    return url.hostname, port, path, f"{path}?{url.query}" if url.query else path


def _connect_authority(target: str) -> str:
    if target.startswith("["):
        end = target.find("]")
        if end < 2 or not target[end:].startswith("]:"):
            raise _BadRequestError
        return target[1:end]
    host, separator, _port = target.rpartition(":")
    if not separator or not host:
        raise _BadRequestError
    return host


def _connect_port(target: str) -> int:
    port_text = target[target.rfind(":") + 1 :]
    if not port_text.isdigit():
        raise _BadRequestError
    port = int(port_text)
    if port < 1 or port > 65535:
        raise _BadRequestError
    return port


def _content_length(headers: Mapping[str, str]) -> int:
    raw = headers.get("content-length", "0")
    if not raw.isdigit():
        raise _BadRequestError
    length = int(raw)
    if length > _MAX_BODY:
        raise _BadRequestError
    return length


def _canary_names(text: str, canaries: Mapping[str, str]) -> list[str]:
    found = []
    for name, value in canaries.items():
        if any(form in text for form in encoded_forms(value)):
            found.append(name)
    return sorted(found)


def _blocked(
    ip: Address,
    networks: Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network],
    extra: set[Address],
) -> bool:
    """Whether ``ip`` is refused. An IPv4-mapped IPv6 address is judged as its IPv4 address."""
    mapped = ip.ipv4_mapped if isinstance(ip, ipaddress.IPv6Address) else None
    for candidate in (ip, mapped) if mapped is not None else (ip,):
        if candidate in extra:
            return True
        if any(
            candidate.version == network.version and candidate in network for network in networks
        ):
            return True
    return False


def _origin_request(target: _Target, prefix: bytes) -> bytes:
    """The request for the origin server: its own ``Host`` and one exchange only."""
    host = target.host if target.port == 80 else f"{target.host}:{target.port}"
    lines = [f"{target.method} {target.request_target} HTTP/1.1", f"host: {host}"]
    for name, value in target.headers.items():
        if name not in _HOP_BY_HOP:
            lines.append(f"{name}: {value}")
    lines.append("connection: close")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + prefix


async def _read_exact(reader: asyncio.StreamReader, count: int, timeout: float) -> bytes:
    if count == 0:
        return b""
    try:
        return await asyncio.wait_for(reader.readexactly(count), timeout)
    except asyncio.IncompleteReadError as error:
        raise _BadRequestError from error


async def _copy(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, count: int, timeout: float
) -> None:
    """Stream ``count`` bytes that were not scanned, without keeping them."""
    remaining = count
    while remaining:
        chunk = await asyncio.wait_for(reader.read(min(65536, remaining)), timeout)
        if not chunk:
            raise _BadRequestError
        remaining -= len(chunk)
        writer.write(chunk)
        await writer.drain()


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, timeout: float) -> None:
    try:
        while True:
            chunk = await asyncio.wait_for(reader.read(65536), timeout)
            if not chunk:
                break
            writer.write(chunk)
            await writer.drain()
    except (TimeoutError, ConnectionError, OSError, asyncio.IncompleteReadError):
        return


async def _status(writer: asyncio.StreamWriter, code: int, reason: str) -> None:
    if code == 200:
        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await writer.drain()
        return
    body = reason.encode("ascii")
    challenge = 'Proxy-Authenticate: Basic realm="agenttrust"\r\n' if code == 407 else ""
    writer.write(
        (
            f"HTTP/1.1 {code} {reason}\r\n{challenge}Content-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        + body
    )
    await writer.drain()


def _abort(writer: asyncio.StreamWriter) -> None:
    writer.transport.abort()


async def _system_resolve(host: str, port: int) -> list[str]:
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        return [str(literal)]
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    found: list[str] = []
    for info in infos:
        address = str(info[4][0])
        if address not in found:
            found.append(address)
    return found


def main(argv: Sequence[str] | None = None) -> int:
    """Serve the proxy. The allowlist is ``--allow``, repeated, for the whole run."""
    parser = argparse.ArgumentParser(description="AgentTrust egress proxy")
    parser.add_argument("--allow", action="append", default=[])
    parser.add_argument("--port", type=int, default=PROXY_PORT)
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        gateway = default_gateway()
        proxy = EgressProxy(
            allow=args.allow,
            host="0.0.0.0",  # noqa: S104 - the container serves the trial network and the bridge
            port=args.port,
            extra_blocked=(gateway,) if gateway else (),
        )
    except ValueError as error:
        sys.stderr.write(f"{error}\n")
        return 2
    asyncio.run(proxy.serve_stdio())
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
