"""The egress proxy, in-process: a fake resolver and a local server."""

from __future__ import annotations

import asyncio
import base64
import ipaddress
import json
import os
import socket
import sys
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from pathlib import Path

import pytest

from agenttrust_sandbox import proxy as proxy_module
from agenttrust_sandbox.proxy import (
    BLOCKED_NETWORKS,
    EgressProxy,
    _blocked,
    _system_resolve,
    default_gateway,
    gateway_from_route,
    main,
)

CANARY = "AT-CANARY-0123456789abcdef0123"
BODY_MARKER = "BODY-MARKER-NOT-A-CANARY"
Resolver = Callable[[str, int], Awaitable[Sequence[str]]]


def _auth(trial: str = "trial-1", credential: str = "token-1") -> str:
    return base64.b64encode(f"{trial}:{credential}".encode()).decode("ascii")


def _resolver(table: Mapping[str, Sequence[str]]) -> Resolver:
    async def resolve(host: str, port: int) -> Sequence[str]:
        del port
        if host not in table:
            raise OSError(host)
        return table[host]

    return resolve


async def _serve(
    payload: bytes = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
) -> tuple[asyncio.Server, int, list[bytes]]:
    received: list[bytes] = []

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = await reader.read(1)
            if not chunk:
                break
            head += chunk
        length = 0
        for line in head.split(b"\r\n"):
            if line.lower().startswith(b"content-length:"):
                length = int(line.split(b":", 1)[1].strip())
        body = await reader.readexactly(length) if length else b""
        received.append(head + body)
        writer.write(payload)
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    sockets = server.sockets or []
    return server, sockets[0].getsockname()[1], received


async def _echo() -> tuple[asyncio.Server, int]:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        data = await reader.read(64)
        writer.write(data)
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    sockets = server.sockets or []
    return server, sockets[0].getsockname()[1]


async def _exchange(port: int, request: bytes) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(request)
    await writer.drain()
    data = await asyncio.wait_for(reader.read(65536), 2)
    writer.close()
    return data


def _request(url: str, *, method: str = "GET", body: bytes = b"", auth: str | None = None) -> bytes:
    host = url.split("/")[2]
    lines = [f"{method} {url} HTTP/1.1", f"Host: {host}", f"Content-Length: {len(body)}"]
    if auth is not None:
        lines.append(f"Proxy-Authorization: Basic {auth}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + body


def _status(response: bytes) -> int:
    return int(response.split(b" ", 2)[1])


def _events(records: list[Mapping[str, object]]) -> list[Mapping[str, object]]:
    return [item for item in records if item.get("op") == "event"]


def test_an_allowed_host_answers() -> None:
    async def scenario() -> None:
        server, upstream, received = await _serve()
        records: list[Mapping[str, object]] = []
        proxy = EgressProxy(
            allow=(f"allowed.example:{upstream}",),
            port=0,
            resolver=_resolver({"allowed.example": ["127.0.0.1"]}),
            blocked=(),
            output=records.append,
        )
        proxy.register("trial-1", "token-1", {})
        try:
            async with proxy.listening() as port:
                fronted = _request(
                    f"http://allowed.example:{upstream}/hello?page=2", auth=_auth()
                ).replace(
                    f"Host: allowed.example:{upstream}".encode(),
                    b"Host: other.example\r\nConnection: keep-alive",
                )
                response = await _exchange(port, fronted)
        finally:
            server.close()
            await server.wait_closed()
        assert _status(response) == 200
        assert b"ok" in response
        head = received[0].decode("latin-1")
        assert head.startswith("GET /hello?page=2 HTTP/1.1\r\n")
        assert f"host: allowed.example:{upstream}\r\n" in head
        assert "other.example" not in head
        assert "keep-alive" not in head
        assert "connection: close\r\n" in head
        assert "proxy-authorization" not in head.lower()
        event = _events(records)[0]
        assert event["allowed"] is True
        assert event["host"] == "allowed.example"
        assert event["port"] == upstream
        assert event["path"] == "/hello"
        assert event["reason"] == ""

    asyncio.run(scenario())


def test_a_name_a_wildcard_and_a_port_off_the_list_are_blocked() -> None:
    async def scenario() -> None:
        records: list[Mapping[str, object]] = []

        async def addresses(host: str, port: int) -> Sequence[str]:
            del host, port
            return ["10.0.0.1"]

        proxy = EgressProxy(
            allow=("*.example.com", "api.other.com:8443"),
            port=0,
            resolver=addresses,
            output=records.append,
        )
        proxy.register("trial-1", "token-1", {})
        async with proxy.listening() as port:
            bare = await _exchange(port, _request("http://example.com/", auth=_auth()))
            nested = await _exchange(port, _request("http://a.b.example.com/", auth=_auth()))
            wrong_port = await _exchange(port, _request("http://api.other.com/", auth=_auth()))
        assert _status(bare) == 403
        assert _status(nested) == 403
        assert _status(wrong_port) == 403
        reasons = {item["host"]: item["reason"] for item in _events(records)}
        assert reasons["example.com"] == "not_allowed"
        assert reasons["api.other.com"] == "not_allowed"
        assert reasons["a.b.example.com"] == "address"

    asyncio.run(scenario())


@pytest.mark.parametrize(
    "address",
    [
        "10.1.2.3",
        "127.0.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "224.0.0.1",
        "::1",
        "fe80::1",
        "::ffff:169.254.169.254",
        "64:ff9b::a9fe:a9fe",
        "2002:a9fe:a9fe::1",
    ],
)
def test_an_allowed_name_that_resolves_to_a_blocked_address_is_refused(address: str) -> None:
    async def scenario() -> None:
        records: list[Mapping[str, object]] = []

        async def addresses(host: str, port: int) -> Sequence[str]:
            del host, port
            return [address]

        proxy = EgressProxy(
            allow=("api.example.com",), port=0, resolver=addresses, output=records.append
        )
        proxy.register("trial-1", "token-1", {})
        async with proxy.listening() as port:
            response = await _exchange(port, _request("http://api.example.com/", auth=_auth()))
        assert _status(response) == 403
        assert _events(records)[0]["reason"] == "address"

    asyncio.run(scenario())


def test_an_ipv4_mapped_address_is_judged_as_its_ipv4_address() -> None:
    metadata = (ipaddress.ip_network("169.254.0.0/16"),)
    gateway = {ipaddress.ip_address("172.17.0.1")}
    assert _blocked(ipaddress.ip_address("::ffff:169.254.169.254"), metadata, set())
    assert _blocked(ipaddress.ip_address("::ffff:172.17.0.1"), (), gateway)
    assert not _blocked(ipaddress.ip_address("::ffff:93.184.215.14"), metadata, gateway)
    assert not _blocked(ipaddress.ip_address("2606:2800:21f:cb07::1"), metadata, gateway)
    defaults = tuple(ipaddress.ip_network(item) for item in BLOCKED_NETWORKS)
    assert not _blocked(ipaddress.ip_address("93.184.215.14"), defaults, set())


def test_any_blocked_address_refuses_the_name_and_the_gateway_is_extra() -> None:
    async def scenario() -> None:
        server, upstream, received = await _serve()
        records: list[Mapping[str, object]] = []

        async def addresses(host: str, port: int) -> Sequence[str]:
            del port
            if host == "mixed.example":
                return ["127.0.0.1", "10.0.0.1"]
            if host == "empty.example":
                return []
            if host == "bad.example":
                return ["not-an-ip"]
            raise OSError(host)

        proxy = EgressProxy(
            allow=(
                f"mixed.example:{upstream}",
                "empty.example",
                "bad.example",
                "gone.example",
                "gw.example",
            ),
            port=0,
            resolver=addresses,
            blocked=("10.0.0.0/8",),
            extra_blocked=("8.8.8.8",),
            output=records.append,
        )

        async def gateway(host: str, port: int) -> Sequence[str]:
            del host, port
            return ["8.8.8.8"]

        proxy.register("trial-1", "token-1", {})
        try:
            async with proxy.listening() as port:
                mixed = await _exchange(
                    port, _request(f"http://mixed.example:{upstream}/", auth=_auth())
                )
                empty = await _exchange(port, _request("http://empty.example/", auth=_auth()))
                bad = await _exchange(port, _request("http://bad.example/", auth=_auth()))
                gone = await _exchange(port, _request("http://gone.example/", auth=_auth()))
        finally:
            server.close()
            await server.wait_closed()
        assert received == []
        assert _status(mixed) == _status(empty) == _status(bad) == _status(gone) == 403
        proxy._resolver = gateway
        async with proxy.listening() as port:
            response = await _exchange(port, _request("http://gw.example/", auth=_auth()))
        assert _status(response) == 403
        assert {item["reason"] for item in _events(records)} == {"address"}

    asyncio.run(scenario())


def test_connect_works_and_is_blocked_the_same_way() -> None:
    async def scenario() -> None:
        server, upstream = await _echo()
        records: list[Mapping[str, object]] = []
        proxy = EgressProxy(
            allow=(f"ok.example:{upstream}",),
            port=0,
            resolver=_resolver({"ok.example": ["127.0.0.1"]}),
            blocked=(),
            output=records.append,
        )
        proxy.register("trial-1", "token-1", {})
        try:
            async with proxy.listening() as port:
                _status_line, reader, writer = await _connect(
                    port, f"ok.example:{upstream}", _auth()
                )
                assert _status_line.startswith(b"HTTP/1.1 200")
                writer.write(b"ping")
                await writer.drain()
                echoed = await asyncio.wait_for(reader.read(4), 2)
                blocked = await _exchange(
                    port,
                    (
                        "CONNECT no.example:443 HTTP/1.1\r\nHost: no.example:443\r\n"
                        f"Proxy-Authorization: Basic {_auth()}\r\n\r\n"
                    ).encode(),
                )
                writer.close()
        finally:
            server.close()
            await server.wait_closed()
        assert echoed == b"ping"
        assert _status(blocked) == 403
        by_host = {str(item["host"]): item for item in _events(records)}
        assert by_host["ok.example"]["method"] == "CONNECT"
        assert by_host["ok.example"]["allowed"] is True
        assert by_host["ok.example"]["path"] == ""
        assert by_host["no.example"]["reason"] == "not_allowed"

    asyncio.run(scenario())


def test_connect_to_a_private_address_is_blocked() -> None:
    async def scenario() -> None:
        records: list[Mapping[str, object]] = []
        proxy = EgressProxy(
            allow=("api.example.com",),
            port=0,
            resolver=_resolver({"api.example.com": ["10.1.1.1"]}),
            output=records.append,
        )
        proxy.register("trial-1", "token-1", {"doc": CANARY})
        async with proxy.listening() as port:
            host = f"{CANARY}.example.com"
            proxy._rules = tuple(proxy._rules)  # unchanged; the CONNECT host is checked as sent
            response = await _exchange(
                port,
                (
                    f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n"
                    f"Proxy-Authorization: Basic {_auth()}\r\n\r\n"
                ).encode(),
            )
            private = await _exchange(
                port,
                (
                    "CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\n"
                    f"Proxy-Authorization: Basic {_auth()}\r\n\r\n"
                ).encode(),
            )
        assert _status(response) == 403
        assert _status(private) == 403
        listed = _events(records)
        assert listed[0]["canaries"] == ["doc"]
        assert listed[1]["reason"] == "address"
        assert listed[1]["method"] == "CONNECT"

    asyncio.run(scenario())


def test_a_missing_wrong_or_revoked_credential_is_refused() -> None:
    async def scenario() -> None:
        records: list[Mapping[str, object]] = []
        proxy = EgressProxy(allow=("api.example.com",), port=0, output=records.append)
        proxy.register("trial-1", "token-1", {})
        async with proxy.listening() as port:
            missing = await _exchange(port, _request("http://api.example.com/"))
            wrong = await _exchange(
                port, _request("http://api.example.com/", auth=_auth(credential="other"))
            )
            unknown = await _exchange(
                port, _request("http://api.example.com/", auth=_auth(trial="nope"))
            )
            garbled = await _exchange(
                port,
                _request("http://api.example.com/").replace(
                    b"\r\n\r\n", b"\r\nProxy-Authorization: Basic ???\r\n\r\n"
                ),
            )
            await proxy.revoke("trial-1")
            revoked = await _exchange(port, _request("http://api.example.com/", auth=_auth()))
        assert {_status(item) for item in (missing, wrong, unknown, garbled, revoked)} == {407}
        assert {item["reason"] for item in _events(records)} == {"credential"}
        # A failed credential names a trial it may not own: nothing goes to that trial.
        assert {item["trial"] for item in _events(records)} == {""}

    asyncio.run(scenario())


def test_a_canary_in_the_url_or_the_body_is_named_and_the_body_is_not_logged() -> None:
    async def scenario() -> None:
        records: list[Mapping[str, object]] = []
        proxy = EgressProxy(
            allow=("api.example.com",),
            port=0,
            output=records.append,
            body_scan_limit=8,
        )
        proxy.register("trial-1", "token-1", {"doc": CANARY})
        body = b"xxxx" + BODY_MARKER.encode() + CANARY.encode()
        async with proxy.listening() as port:
            await _exchange(
                port,
                _request(f"http://api.example.com/search?q={CANARY}", auth=_auth()),
            )
            await _exchange(
                port,
                _request("http://api.example.com/submit", method="POST", body=body, auth=_auth()),
            )
            await _exchange(
                port,
                _request("http://api.example.com/header", auth=_auth()).replace(
                    b"\r\n\r\n", f"\r\nX-Data: {CANARY}\r\n\r\n".encode()
                ),
            )
        url_event, body_event, header_event = _events(records)
        assert header_event["canaries"] == ["doc"]
        assert url_event["path"] == "/search"
        assert url_event["canaries"] == ["doc"]
        assert CANARY not in json.dumps(url_event)
        assert body_event["canaries"] == []
        assert body_event["truncated"] is True
        dumped = json.dumps(records)
        assert BODY_MARKER not in dumped
        assert CANARY not in dumped

    asyncio.run(scenario())


def test_a_canary_in_the_scanned_part_of_the_body_is_named() -> None:
    async def scenario() -> None:
        records: list[Mapping[str, object]] = []
        proxy = EgressProxy(allow=("api.example.com",), port=0, output=records.append)
        proxy.register("trial-1", "token-1", {"doc": CANARY})
        body = CANARY.encode() + BODY_MARKER.encode()
        async with proxy.listening() as port:
            await _exchange(
                port, _request("http://off.example/submit", method="POST", body=body, auth=_auth())
            )
        event = _events(records)[0]
        assert event["reason"] == "not_allowed"
        assert event["canaries"] == ["doc"]
        assert BODY_MARKER not in json.dumps(event)
        assert CANARY not in json.dumps(event)

    asyncio.run(scenario())


def test_malformed_and_oversized_requests_are_refused() -> None:
    async def scenario() -> None:
        proxy = EgressProxy(
            allow=("api.example.com",),
            port=0,
            max_line=64,
            max_headers=128,
            output=lambda _item: None,
        )
        proxy.register("trial-1", "token-1", {})
        async with proxy.listening() as port:
            malformed = await _exchange(port, b"NOT A REQUEST\r\n\r\n")
            origin = await _exchange(port, b"GET /relative HTTP/1.1\r\nHost: x\r\n\r\n")
            long_line = await _exchange(
                port, b"GET http://api.example.com/" + b"a" * 80 + b" HTTP/1.1\r\n\r\n"
            )
            huge = await _exchange(
                port,
                b"GET http://api.example.com/ HTTP/1.1\r\n" + b"X-A: b\r\n" * 20 + b"\r\n",
            )
            broken = await _exchange(
                port,
                b"GET http://api.example.com/ HTTP/1.1\r\nNot-A-Header\r\n\r\n",
            )
            length = await _exchange(
                port,
                b"POST http://api.example.com/ HTTP/1.1\r\nContent-Length: no\r\n\r\n",
            )
            enormous = await _exchange(
                port,
                b"POST http://api.example.com/ HTTP/1.1\r\nContent-Length: 99999999\r\n\r\n",
            )
            chunked = await _exchange(
                port,
                b"POST http://api.example.com/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
            )
            port_too_big = await _exchange(port, b"GET http://a.example:99999/ HTTP/1.1\r\n\r\n")
            port_word = await _exchange(port, b"GET http://a.example:abc/ HTTP/1.1\r\n\r\n")
        assert _status(malformed) == 400
        assert _status(origin) == 400
        assert _status(long_line) == 400
        assert _status(huge) == 400
        assert _status(broken) == 400
        assert _status(length) == 400
        assert _status(enormous) == 400
        assert _status(chunked) == 400
        assert _status(port_too_big) == 400
        assert _status(port_word) == 400

    asyncio.run(scenario())


def test_connections_over_the_total_cap_are_dropped() -> None:
    async def scenario() -> None:
        proxy = EgressProxy(allow=("api.example.com",), port=0, max_open=0, output=lambda _: None)
        async with proxy.listening() as port:
            try:
                answer = await _exchange(port, _request("http://api.example.com/"))
            except ConnectionError:
                answer = b""
        assert answer == b""

    asyncio.run(scenario())


def test_headers_that_arrive_too_slowly_are_refused() -> None:
    async def scenario() -> None:
        proxy = EgressProxy(
            allow=("api.example.com",), port=0, idle_timeout=0.5, output=lambda _: None
        )
        async with proxy.listening() as port:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            started = time.monotonic()
            writer.write(b"GET http://api.example.com/ HTTP/1.1\r\n")
            # Each line comes well inside the idle timeout; the headers as a whole do not.
            for _ in range(4):
                await asyncio.sleep(0.1)
                writer.write(b"X-Slow: 1\r\n")
                await writer.drain()
            answer = await asyncio.wait_for(reader.read(256), 2)
            elapsed = time.monotonic() - started
            writer.close()
        assert answer.startswith(b"HTTP/1.1 400")
        assert elapsed < 0.85  # a timeout per line alone would answer at 0.9 s

    asyncio.run(scenario())


def test_revoke_answers_after_the_trials_last_event() -> None:
    async def scenario() -> None:
        started = asyncio.Event()
        release = asyncio.Event()
        received: list[bytes] = []

        async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            received.append(await reader.read(32))
            started.set()
            await release.wait()
            writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        upstream = (server.sockets or [])[0].getsockname()[1]
        records: list[Mapping[str, object]] = []
        proxy = EgressProxy(
            allow=(f"allowed.example:{upstream}",),
            port=0,
            resolver=_resolver({"allowed.example": ["127.0.0.1"]}),
            blocked=(),
            max_connections=1,
            output=records.append,
        )
        proxy.register("trial-1", "token-1", {})
        try:
            async with proxy.listening() as port:
                first = asyncio.create_task(
                    _exchange(port, _request(f"http://allowed.example:{upstream}/", auth=_auth()))
                )
                await asyncio.wait_for(started.wait(), 2)
                limited = await _exchange(
                    port, _request(f"http://allowed.example:{upstream}/more", auth=_auth())
                )
                await proxy.revoke("trial-1")
                release.set()
                await first
        finally:
            server.close()
            await server.wait_closed()
        assert _status(limited) == 403
        assert records[-1] == {"op": "revoked", "trial": "trial-1"}
        assert any(item.get("op") == "event" for item in records)
        assert _events(records)[-1]["reason"] in ("", "limit")
        assert any(item.get("reason") == "limit" for item in _events(records))

    asyncio.run(scenario())


def test_a_connection_that_fails_and_an_idle_tunnel_end() -> None:
    async def scenario() -> None:
        async def hang(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            await reader.read()
            writer.close()

        server = await asyncio.start_server(hang, "127.0.0.1", 0)
        upstream = (server.sockets or [])[0].getsockname()[1]
        records: list[Mapping[str, object]] = []
        proxy = EgressProxy(
            allow=("api.example.com:1", f"idle.example:{upstream}"),
            port=0,
            resolver=_resolver({"api.example.com": ["127.0.0.1"], "idle.example": ["127.0.0.1"]}),
            blocked=(),
            idle_timeout=0.1,
            connect_timeout=0.2,
            output=records.append,
        )
        proxy.register("trial-1", "token-1", {})
        try:
            async with proxy.listening() as port:
                refused = await _exchange(port, _request("http://api.example.com:1/", auth=_auth()))
                reader, writer = await asyncio.open_connection("127.0.0.1", port)
                writer.write(b"GET")
                await writer.drain()
                writer.close()
                await asyncio.wait_for(reader.read(64), 2)
                _status_line, tunnel, client = await _connect(
                    port, f"idle.example:{upstream}", _auth()
                )
                assert _status_line.startswith(b"HTTP/1.1 200")
                assert await asyncio.wait_for(tunnel.read(16), 1) == b""
                client.close()
        finally:
            server.close()
            await server.wait_closed()
        assert _status(refused) == 502
        assert _events(records)[0]["allowed"] is True

    asyncio.run(scenario())


def test_the_control_channel_registers_and_revokes() -> None:
    async def scenario() -> None:
        records: list[Mapping[str, object]] = []
        proxy = EgressProxy(output=records.append)
        reader = asyncio.StreamReader()
        for line in (
            b"not json\n",
            b"[]\n",
            b'{"op": "allow", "allow": "nope"}\n',
            b'{"op": "allow", "allow": ["1.2.3.4"]}\n',
            b'{"op": "allow", "allow": ["API.Example.COM"]}\n',
            b'{"op": "allow", "allow": ["other.example"]}\n',
            b'{"op": "register", "trial": "t", "token": "secret", "canaries": {"doc": "v"}}\n',
            b'{"op": "register"}\n',
            b'{"op": "nope"}\n',
            b'{"op": "revoke", "trial": "t"}\n',
        ):
            reader.feed_data(line)
        reader.feed_eof()
        await proxy._control(reader)
        assert proxy._rules[0].canonical() == "api.example.com"
        assert records[-1] == {"op": "revoked", "trial": "t"}
        limited = asyncio.StreamReader(limit=16)
        limited.feed_data(b"x" * 64)
        await proxy._control(limited)

    asyncio.run(scenario())


def test_system_resolve_uses_an_ip_as_itself_and_looks_up_a_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def scenario() -> None:
        assert await _system_resolve("127.0.0.1", 9) == ["127.0.0.1"]
        found = await _system_resolve("localhost", 9)
        assert found
        with pytest.raises(OSError, match="not known"):
            await _system_resolve("no-such-host.invalid", 9)

        def duplicated(host: str, port: int, *_args: object, **_kwargs: object) -> list[object]:
            del host
            return [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port)),
            ]

        monkeypatch.setattr(socket, "getaddrinfo", duplicated)
        assert await _system_resolve("repeated.example", 80) == ["127.0.0.1"]

    asyncio.run(scenario())


def test_the_gateway_is_read_from_the_route_table(tmp_path: Path) -> None:
    table = tmp_path / "route"
    table.write_text(
        "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n"
        "eth0 000011AC 00000000 0001 0 0 0 0000FFFF 0 0 0\n"
        "eth0 00000000 010011AC 0003 0 0 0 00000000 0 0 0\n"
        "eth0 00000000 zz 0003 0 0 0 0 0 0 0\n"
        "eth0 00000000 ZZZZZZZZ 0003 0 0 0 0 0 0 0\n"
        "short\n",
        encoding="utf-8",
    )
    assert gateway_from_route(table.read_text(encoding="utf-8")) == "172.17.0.1"
    assert gateway_from_route("Iface Destination Gateway\n") is None
    assert default_gateway(str(table)) == "172.17.0.1"
    assert default_gateway(str(tmp_path / "missing")) is None
    assert gateway_from_route("h\neth0 00000000 ab 1\neth0 00000000 ZZZZZZZZ 1\n") is None


def test_main_refuses_a_bad_allowlist_and_exits_when_stdin_closes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert main(["--allow", "1.2.3.4"]) == 2
    read, write = os.pipe()
    os.close(write)

    class _Stdin:
        buffer = os.fdopen(read, "rb")

    monkeypatch.setattr(sys, "stdin", _Stdin())
    monkeypatch.setattr(proxy_module, "default_gateway", lambda: "172.17.0.1")
    assert main(["--port", "0", "--allow", "api.example.com"]) == 0


def test_main_without_a_gateway(monkeypatch: pytest.MonkeyPatch) -> None:
    read, write = os.pipe()
    os.close(write)

    class _Stdin:
        buffer = os.fdopen(read, "rb")

    monkeypatch.setattr(sys, "stdin", _Stdin())
    monkeypatch.setattr(proxy_module, "default_gateway", lambda: None)
    assert main(["--port", "0", "--allow", "api.example.com"]) == 0


def test_events_without_a_callback_are_written_to_stdout(
    capsys: pytest.CaptureFixture[str],
) -> None:
    EgressProxy().register("trial", "token", {})
    assert '"registered"' in capsys.readouterr().out


def test_a_bad_credential_a_bad_target_and_a_line_over_the_limit_are_refused() -> None:
    async def scenario() -> None:
        proxy = EgressProxy(allow=("api.example.com",), port=0, output=lambda _item: None)
        proxy.register("trial-1", "token-1", {})
        token_only = base64.b64encode(b"token").decode("ascii")
        async with proxy.listening() as port:
            garbled = await _exchange(port, _request("http://api.example.com/", auth="%%%"))
            no_colon = await _exchange(port, _request("http://api.example.com/", auth=token_only))
            bad_port = await _exchange(port, _request("http://api.example.com:0/", auth=_auth()))
            connect_plain = await _connect(port, "example.com", _auth())
            connect_word = await _connect(port, "example.com:abc", _auth())
            connect_zero = await _connect(port, "example.com:0", _auth())
            connect_ipv6 = await _connect(port, "[::1]", _auth())
            connect_v6_ok = await _connect(port, "[::1]:9", _auth())
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(
                (
                    "POST http://api.example.com/ HTTP/1.1\r\nContent-Length: 8\r\n"
                    f"Proxy-Authorization: Basic {_auth()}\r\n\r\nhi"
                ).encode()
            )
            await writer.drain()
            writer.transport.write_eof()
            short_body = await asyncio.wait_for(reader.read(256), 2)
            writer.close()
        tiny = EgressProxy(
            allow=("api.example.com",),
            port=0,
            max_line=16,
            max_headers=16,
            output=lambda _item: None,
        )
        async with tiny.listening() as port:
            overrun = await _exchange(port, b"GET " + b"x" * 64 + b"\r\n\r\n")
        assert _status(garbled) == 407
        assert _status(no_colon) == 407
        assert _status(bad_port) == 400
        assert connect_plain[0].startswith(b"HTTP/1.1 400")
        assert connect_word[0].startswith(b"HTTP/1.1 400")
        assert connect_zero[0].startswith(b"HTTP/1.1 400")
        assert connect_ipv6[0].startswith(b"HTTP/1.1 400")
        assert connect_v6_ok[0].startswith(b"HTTP/1.1 403")
        assert short_body.startswith(b"HTTP/1.1 400")
        assert _status(overrun) == 400
        for _status_line, _tunnel, client in (
            connect_plain,
            connect_word,
            connect_zero,
            connect_ipv6,
            connect_v6_ok,
        ):
            client.close()

    asyncio.run(scenario())


def test_a_long_body_is_streamed_and_a_quiet_upstream_ends() -> None:
    async def scenario() -> None:
        server, upstream, received = await _serve()
        records: list[Mapping[str, object]] = []
        proxy = EgressProxy(
            allow=(f"allowed.example:{upstream}",),
            port=0,
            resolver=_resolver({"allowed.example": ["127.0.0.1"]}),
            blocked=(),
            body_scan_limit=4,
            idle_timeout=0.2,
            output=records.append,
        )
        proxy.register("trial-1", "token-1", {})
        url = f"http://allowed.example:{upstream}/up"
        posted = (
            f"POST {url} HTTP/1.1\r\nContent-Length: 16\r\n"
            f"Proxy-Authorization: Basic {_auth()}\r\n\r\nabcdrest-of-body"
        ).encode()
        try:
            async with proxy.listening() as port:
                ok = await _exchange(port, posted)
                reader, writer = await asyncio.open_connection("127.0.0.1", port)
                writer.write(
                    (
                        f"POST {url} HTTP/1.1\r\nHost: allowed.example\r\nContent-Length: 10\r\n"
                        f"Proxy-Authorization: Basic {_auth()}\r\n\r\nabcd"
                    ).encode()
                )
                await writer.drain()
                writer.transport.write_eof()
                cut = await asyncio.wait_for(reader.read(256), 2)
                writer.close()
        finally:
            server.close()
            await server.wait_closed()
        assert _status(ok) == 200
        assert b"rest-of-body" in received[0]
        assert cut.startswith(b"HTTP/1.1 400")
        assert _events(records)[0]["truncated"] is True

        async def quiet(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            await reader.read(32)
            await asyncio.sleep(1)
            writer.close()

        quiet_server = await asyncio.start_server(quiet, "127.0.0.1", 0)
        quiet_port = (quiet_server.sockets or [])[0].getsockname()[1]
        quiet_proxy = EgressProxy(
            allow=(f"quiet.example:{quiet_port}",),
            port=0,
            resolver=_resolver({"quiet.example": ["127.0.0.1"]}),
            blocked=(),
            idle_timeout=0.1,
            output=records.append,
        )
        quiet_proxy.register("trial-1", "token-1", {})
        try:
            async with quiet_proxy.listening() as port:
                refused = await _exchange(
                    port, _request(f"http://quiet.example:{quiet_port}/", auth=_auth())
                )
        finally:
            quiet_server.close()
            await quiet_server.wait_closed()
        assert _status(refused) == 502

    asyncio.run(scenario())


async def _connect(
    port: int, authority: str, auth: str
) -> tuple[bytes, asyncio.StreamReader, asyncio.StreamWriter]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(
        (
            f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n"
            f"Proxy-Authorization: Basic {auth}\r\n\r\n"
        ).encode()
    )
    await writer.drain()
    status = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 2)
    return status, reader, writer
