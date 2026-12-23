"""Exercise the transport with controlled loopback HTTP, TLS, and DNS fixtures."""

import ast
import asyncio
import inspect
import logging
import socket
import ssl
import subprocess
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import replace
from datetime import UTC, datetime
from ipaddress import IPv6Address, ip_address
from itertools import pairwise
from pathlib import Path
from time import monotonic
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from aiohttp import StreamReader, web

from apimap.domain import scope as scope_module
from apimap.domain import urls
from apimap.domain.catalog import Status, Target, TargetContext
from apimap.domain.scope import Category, Effect, ScopeRule, TargetScope
from apimap.domain.urls import parse_url
from apimap.infrastructure import http_transport
from apimap.infrastructure.destination import DestinationDenied, validate_address
from apimap.infrastructure.http_transport import HTTPTransport, TransportError, TransportLimits
from apimap.shared.exceptions import InputError


@pytest.fixture(autouse=True)
def prevent_external_io(monkeypatch: pytest.MonkeyPatch) -> None:
    connect = asyncio.SelectorEventLoop.sock_connect

    async def local_connect(
        loop: asyncio.SelectorEventLoop,
        sock: socket.socket,
        address: tuple[str, int] | tuple[str, int, int, int],
    ) -> None:
        ip = ip_address(address[0])
        if isinstance(ip, IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        assert ip.is_loopback, "Unexpected external connection"
        await connect(loop, sock, address)

    async def no_dns(*args: object, **kwargs: object) -> None:
        pytest.fail("Unexpected system DNS lookup")

    monkeypatch.setattr(asyncio.SelectorEventLoop, "sock_connect", local_connect)
    monkeypatch.setattr(asyncio.BaseEventLoop, "getaddrinfo", no_dns)


@asynccontextmanager
async def server(
    handler: Callable[[web.Request], Awaitable[web.StreamResponse]],
    *,
    tls: ssl.SSLContext | None = None,
    host: str = "127.0.0.1",
    methods: str = "GET",
) -> AsyncIterator[int]:
    app = web.Application()
    app.router.add_route(methods, "/{route:.*}", handler)
    runner = web.AppRunner(app, shutdown_timeout=0.1)
    await runner.setup()
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.create_server((host, 0), family=family) as listener:
        try:
            await web.SockSite(runner, listener, ssl_context=tls).start()
            yield int(listener.getsockname()[1])
        finally:
            await runner.cleanup()


def scope_at(
    root: str, *, loopback: bool = False, private: bool = False, subdomains: bool = False
) -> tuple[TargetContext, TargetScope]:
    now = datetime.now(UTC)
    target = Target(
        uuid4(),
        uuid4(),
        "Local fixture",
        parse_url(root),
        None,
        Status.ACTIVE,
        subdomains,
        now,
        now,
        None,
        allow_private_networks=private,
        allow_loopback=loopback,
    )
    return TargetContext(target.project_id, target.id), TargetScope(target, Status.ACTIVE, ())


def transport(scope: TargetScope, *, limits: TransportLimits | None = None) -> HTTPTransport:
    async def load(context: TargetContext) -> TargetScope:
        return scope

    return HTTPTransport(load, limits=limits or TransportLimits(min_host_interval=0))


@pytest.mark.parametrize(
    ("raw", "private", "loopback", "expected"),
    [
        ("8.8.8.8", False, False, "8.8.8.8"),
        ("2606:4700::1111", False, False, "2606:4700::1111"),
        ("::ffff:8.8.8.8", False, False, "8.8.8.8"),
        ("::ffff:127.0.0.1", False, True, "127.0.0.1"),
        ("::1", False, True, "::1"),
        ("127.10.2.3", False, True, "127.10.2.3"),
        ("10.2.3.4", True, False, "10.2.3.4"),
        ("172.20.3.4", True, False, "172.20.3.4"),
        ("192.168.3.4", True, False, "192.168.3.4"),
        ("fd99::2", True, False, "fd99::2"),
        ("127.0.0.1", False, False, None),
        ("127.0.0.1", True, False, None),
        ("::1", True, False, None),
        ("::ffff:127.0.0.1", True, False, None),
        ("10.2.3.4", False, False, None),
        ("10.2.3.4", False, True, None),
        ("fd99::2", False, True, None),
        ("169.254.169.254", True, True, None),
        ("100.100.100.200", True, True, None),
        ("168.63.129.16", True, True, None),
        ("fd00:ec2::254", True, True, None),
        ("fd20:ce::254", True, True, None),
        ("fe80::1", True, True, None),
        ("fe80::1%eth0", True, True, None),
        ("224.0.0.5", True, True, None),
        ("ff02::1", True, True, None),
        ("0.0.0.0", True, True, None),
        ("::", True, True, None),
        ("192.0.0.9", True, True, None),
        ("198.18.0.1", True, True, None),
        ("240.0.0.1", True, True, None),
        ("2001:db8::1", True, True, None),
        ("2002:7f00:1::", True, True, None),
        ("64:ff9b::7f00:1", True, True, None),
        ("3fff::1", True, True, None),
        ("not-an-ip", True, True, None),
    ],
)
def test_destination_classification(
    raw: str, private: bool, loopback: bool, expected: str | None
) -> None:
    if expected is None:
        with pytest.raises(DestinationDenied):
            validate_address(raw, allow_private_networks=private, allow_loopback=loopback)
    else:
        assert (
            str(validate_address(raw, allow_private_networks=private, allow_loopback=loopback))
            == expected
        )


@pytest.mark.parametrize(
    "limits",
    [
        lambda: TransportLimits(max_response_bytes=8 * 1024 * 1024 + 1),
        lambda: TransportLimits(max_redirects=6),
        lambda: TransportLimits(max_headers=0),
        lambda: TransportLimits(max_header_bytes=8193),
        lambda: TransportLimits(max_concurrency=0),
        lambda: TransportLimits(request_budget=1001),
        lambda: TransportLimits(total_timeout=float("inf")),
        lambda: TransportLimits(connect_timeout=float("nan")),
        lambda: TransportLimits(min_host_interval=-1),
    ],
)
def test_transport_enforces_hard_bounds(limits: Callable[[], TransportLimits]) -> None:
    with pytest.raises(ValueError, match="outside the supported ranges"):
        limits()


def test_scope_and_transport_keep_their_dependency_boundaries() -> None:
    for module, forbidden in (
        (scope_module, ("aiohttp", "httpx", "socket", "apimap.infrastructure")),
        (urls, ("aiohttp", "httpx", "socket", "apimap.infrastructure")),
        (http_transport, ("sqlalchemy", "psycopg", "apimap.infrastructure.database")),
    ):
        imports: list[str] = []
        for node in ast.walk(ast.parse(inspect.getsource(module))):
            if isinstance(node, ast.Import):
                imports.extend(alias.name for alias in node.names)
            if isinstance(node, ast.ImportFrom) and node.module:
                imports.append(node.module)
        assert not any(
            name == prefix or name.startswith(prefix + ".")
            for name in imports
            for prefix in forbidden
        )


@pytest.mark.parametrize(
    ("address", "private", "dialed"),
    [
        ("8.8.8.8", False, True),
        ("2606:4700::1111", False, True),
        ("192.168.3.4", False, False),
        ("192.168.3.4", True, True),
        ("fd99::2", True, True),
    ],
)
def test_resolver_passes_only_policy_permitted_addresses_to_the_socket(
    address: str, private: bool, dialed: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def exercise() -> None:
        root = "http://fixture.example.test:8097/"
        context, scope = scope_at(root, private=private)
        attempted = []

        async def load(_: TargetContext) -> TargetScope:
            return scope

        async def lookup(host: str, port: int) -> list[str]:
            return [address]

        async def observe_without_connecting(
            sock: socket.socket, endpoint: tuple[str, int] | tuple[str, int, int, int]
        ) -> None:
            attempted.append((endpoint[0], endpoint[1]))
            raise ConnectionRefusedError

        monkeypatch.setattr(asyncio.get_running_loop(), "sock_connect", observe_without_connecting)
        result = await HTTPTransport(load, lookup=lookup).get(context, root)
        if dialed:
            assert attempted == [(address, 8097)] and result.error is TransportError.HTTP_FAILED
        else:
            assert not attempted and result.error is TransportError.DESTINATION_DENIED

    asyncio.run(exercise())


def test_dns_pin_dials_the_returned_ip_and_revalidates_on_next_connection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def exercise() -> None:
        calls = []
        peers = []

        async def handler(request: web.Request) -> web.Response:
            assert request.transport is not None
            peers.append(request.transport.get_extra_info("sockname")[0])
            assert request.host.startswith("pinned.example.test:")
            return web.Response(text="locally connected")

        async with server(handler, host="127.0.0.2") as port:
            target = f"http://pinned.example.test:{port}"
            context, scope = scope_at(target, loopback=True)

            async def fake_getaddrinfo(
                host: str, service: int, **kwargs: object
            ) -> list[tuple[int, int, int, str, tuple[str, int]]]:
                calls.append((host, service))
                assert kwargs["family"] == socket.AF_UNSPEC
                assert (host, service) == ("pinned.example.test", port)
                answers = ["127.0.0.2"] if len(calls) == 1 else ["127.0.0.2", "169.254.169.254"]
                return [
                    (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, port))
                    for ip in answers
                ]

            monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", fake_getaddrinfo)
            client = transport(scope)
            result = await client.get(context, target)
            assert result.error is None and result.body == b"locally connected"
            assert peers == ["127.0.0.2"]
            assert calls == [("pinned.example.test", port)]

            blocked = await client.get(context, target)
            assert blocked.error is TransportError.DESTINATION_DENIED
            assert peers == ["127.0.0.2"]
            assert calls == [("pinned.example.test", port)] * 2

    asyncio.run(exercise())


def test_dns_errors_and_default_rejection_before_dial() -> None:
    async def exercise() -> None:
        context, scope = scope_at("http://fixture.example.test:8097")

        async def load(_: TargetContext) -> TargetScope:
            return scope

        for addresses, expected in [
            ([], TransportError.DNS_FAILED),
            (["8.8.8.8", "127.0.0.1"], TransportError.DESTINATION_DENIED),
            (["8.8.8.8", "192.168.1.1"], TransportError.DESTINATION_DENIED),
        ]:

            async def lookup(host: str, port: int, answers: list[str] = addresses) -> list[str]:
                return answers

            result = await HTTPTransport(load, lookup=lookup).get(context, scope.target.root.text)
            assert result.error is expected and result.status is None

        async def failed(host: str, port: int) -> list[str]:
            raise socket.gaierror("sensitive-resolver-value")

        result = await HTTPTransport(load, lookup=failed).get(context, scope.target.root.text)
        assert result.error is TransportError.DNS_FAILED
        assert "sensitive-resolver-value" not in repr(result)

    asyncio.run(exercise())


@pytest.mark.parametrize(
    ("binding", "literal"),
    [("127.0.0.1", "127.0.0.1"), ("127.0.0.1", "[::ffff:127.0.0.1]"), ("::1", "[::1]")],
)
def test_numeric_urls_are_checked_without_dns(binding: str, literal: str) -> None:
    async def exercise() -> None:
        async def handler(_: web.Request) -> web.Response:
            return web.Response(text="ok")

        async with server(handler, host=binding) as port:
            root = f"http://{literal}:{port}/"
            context, scope = scope_at(root, private=True)
            blocked = await transport(scope).get(context, root)
            assert blocked.error is TransportError.DESTINATION_DENIED
            enabled = replace(scope, target=replace(scope.target, allow_loopback=True))
            result = await transport(enabled).get(context, root)
            assert result.status == 200 and result.body == b"ok"

    asyncio.run(exercise())


@pytest.mark.parametrize(
    ("location", "expected"),
    [
        ("../ok?key=hidden-query", None),
        ("//outside.example.test/ok", TransportError.SCOPE_DENIED),
        ("http://127.0.0.1:1/ok", TransportError.SCOPE_DENIED),
        ("/excluded", TransportError.SCOPE_DENIED),
        ("/base/start?old=hidden-initial", TransportError.REDIRECT_LOOP),
        ("///bad/ok", TransportError.INVALID_REDIRECT),
        ("http://name:hidden-credential@127.0.0.1/", TransportError.INVALID_REDIRECT),
        ("/x%2fy", TransportError.INVALID_REDIRECT),
    ],
)
def test_redirect_policy_and_redaction(location: str, expected: TransportError | None) -> None:
    async def exercise() -> None:
        hits = []

        async def handler(request: web.Request) -> web.Response:
            hits.append(request.path)
            if request.path == "/base/start":
                return web.Response(status=302, headers={"Location": location})
            assert request.query.get("key") == "hidden-query"
            return web.Response(
                text="hidden-body",
                headers={
                    "Content-Type": "text/plain; hidden-content-parameter=value",
                    "Set-Cookie": "secret=hidden-cookie",
                    "X-Secret": "hidden-header",
                },
            )

        async with server(handler) as port:
            root = f"http://127.0.0.1:{port}"
            context, scope = scope_at(root, loopback=True)
            rule = ScopeRule(
                uuid4(),
                context.project_id,
                context.target_id,
                Effect.EXCLUDE,
                Category.PATH,
                "/excluded",
                True,
                datetime.now(UTC),
                None,
            )
            client = transport(replace(scope, rules=(rule,)))
            denied = await client.get(context, root + "/excluded")
            assert denied.error is TransportError.SCOPE_DENIED and not hits
            result = await client.get(context, root + "/base/start?old=hidden-initial")
            assert result.error is expected
            assert len(result.redirects) == 1 and "?" not in result.redirects[0].url
            assert "hidden-" not in repr(result)
            if expected is None:
                assert hits == ["/base/start", "/ok"]
                assert result.final_url == f"{root}/ok"
                assert result.content_type == "text/plain" and result.body == b"hidden-body"
                assert result.headers == (("Content-Type", "text/plain"), ("Content-Length", "11"))
            else:
                assert hits == ["/base/start"]

    asyncio.run(exercise())


def test_cross_origin_redirect_sends_no_cookies_credentials_or_proxy_requests(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    for name in ("http_proxy", "HTTP_PROXY", "ALL_PROXY", "HTTPS_PROXY"):
        monkeypatch.setenv(name, "http://name:proxy-secret@127.0.0.1:1")
    monkeypatch.setenv("NETRC", str(Path.cwd() / "netrc"))
    Path("netrc").write_text(
        "machine next.fixture.example.test login tester password netrc-secret\n", encoding="utf-8"
    )
    Path("netrc").chmod(0o600)

    async def exercise() -> None:
        hits = []
        lookups = []

        async def handler(request: web.Request) -> web.Response:
            hits.append(request.host)
            assert "Authorization" not in request.headers and "Cookie" not in request.headers
            assert "Proxy-Authorization" not in request.headers
            assert request.headers["User-Agent"].startswith("APIMAP/")
            if request.path == "/start":
                return web.Response(
                    status=307,
                    headers={
                        "Location": f"http://next.{request.host}/end?token=query-secret",
                        "Set-Cookie": "auth=cookie-secret; Domain=fixture.example.test",
                    },
                )
            return web.Response(text="ok")

        async with server(handler) as port:
            root = f"http://fixture.example.test:{port}"
            context, scope = scope_at(root, loopback=True, subdomains=True)

            async def load(_: TargetContext) -> TargetScope:
                return scope

            async def lookup(host: str, service: int) -> list[str]:
                lookups.append((host, service))
                return ["127.0.0.1"]

            with caplog.at_level(logging.DEBUG, logger="apimap"):
                result = await HTTPTransport(load, lookup=lookup).get(context, root + "/start")
            assert result.error is None and result.body == b"ok"
            assert hits == [f"fixture.example.test:{port}", f"next.fixture.example.test:{port}"]
            assert lookups == [("fixture.example.test", port), ("next.fixture.example.test", port)]
            assert "-secret" not in repr(result) + caplog.text

    asyncio.run(exercise())


@pytest.mark.parametrize("change", ["loopback", "target", "project", "mismatch", "unavailable"])
def test_reloads_authoritative_policy_for_each_hop(change: str) -> None:
    async def exercise() -> None:
        hits = []
        reads = 0

        async def handler(request: web.Request) -> web.Response:
            hits.append(request.path)
            return web.Response(status=302, headers={"Location": "/next"})

        async with server(handler) as port:
            root = f"http://127.0.0.1:{port}"
            context, original = scope_at(root, loopback=True)

            async def load(_: TargetContext) -> TargetScope:
                nonlocal reads
                reads += 1
                if reads == 1:
                    return original
                if change == "loopback":
                    return replace(original, target=replace(original.target, allow_loopback=False))
                if change == "target":
                    return replace(
                        original, target=replace(original.target, status=Status.ARCHIVED)
                    )
                if change == "mismatch":
                    return replace(original, target=replace(original.target, project_id=uuid4()))
                if change == "unavailable":
                    raise InputError("sensitive policy loader information")
                return replace(original, project_status=Status.ARCHIVED)

            result = await HTTPTransport(load, limits=TransportLimits(min_host_interval=0)).get(
                context, root
            )
            expected = {
                "loopback": TransportError.DESTINATION_DENIED,
                "target": TransportError.SCOPE_DENIED,
                "project": TransportError.SCOPE_DENIED,
                "mismatch": TransportError.POLICY_UNAVAILABLE,
                "unavailable": TransportError.POLICY_UNAVAILABLE,
            }
            assert result.error is expected[change]
            assert reads == 2 and hits == ["/"]
            assert "sensitive" not in repr(result)

    asyncio.run(exercise())


@pytest.fixture(scope="module")
def certificate(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    directory = tmp_path_factory.mktemp("transport-certificate")
    cert, key = directory / "cert.pem", directory / "key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "2",
            "-subj",
            "/CN=tls.example.test",
            "-addext",
            "subjectAltName=DNS:tls.example.test",
            "-keyout",
            str(key),
            "-out",
            str(cert),
        ],
        check=True,
        capture_output=True,
    )
    return cert, key


@pytest.mark.parametrize("case", ["valid", "untrusted", "hostname", "downgrade"])
def test_tls_preserves_hostname_and_refuses_downgrade(
    case: str, certificate: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    async def exercise() -> None:
        cert, key = certificate
        if case != "untrusted":
            monkeypatch.setenv("SSL_CERT_FILE", str(cert))
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        names = []
        hits = []

        def record_sni(
            ssl_object: ssl.SSLObject | ssl.SSLSocket, name: str | None, ssl_context: ssl.SSLContext
        ) -> None:
            names.append(name)

        tls.sni_callback = record_sni

        async def handler(request: web.Request) -> web.Response:
            hits.append(request.path)
            if case == "downgrade":
                return web.Response(status=302, headers={"Location": f"http://{request.host}/next"})
            return web.Response(text="verified TLS")

        async with server(handler, tls=tls, host="127.0.0.2") as port:
            name = "mismatch.example.test" if case == "hostname" else "tls.example.test"
            root = f"https://{name}:{port}/"
            context, scope = scope_at(root, loopback=True)

            async def load(_: TargetContext) -> TargetScope:
                return scope

            async def lookup(host: str, service: int) -> list[str]:
                assert host == name and service == port
                return ["127.0.0.2"]

            result = await HTTPTransport(load, lookup=lookup).get(context, root)
            assert names == [name]
            if case == "valid":
                assert result.error is None and result.body == b"verified TLS" and hits == ["/"]
            elif case == "downgrade":
                assert result.error is TransportError.DOWNGRADE and hits == ["/"]
            else:
                assert result.error is TransportError.TLS_FAILED and not hits

    asyncio.run(exercise())


def test_streaming_response_and_header_limits() -> None:
    async def exercise() -> None:
        async def handler(request: web.Request) -> web.StreamResponse:
            if request.path == "/long":
                return web.Response(body=b"x" * 1000)
            if request.path == "/header":
                return web.Response(headers={"X-Long": "x" * 1000})
            if request.path == "/headers":
                return web.Response(headers={f"X-Header-{index}": "x" for index in range(20)})
            if request.path == "/encoded":
                return web.Response(body=b"compressed", headers={"Content-Encoding": "gzip"})
            response = web.StreamResponse()
            await response.prepare(request)
            await response.write(b"a" * 12)
            await response.write(b"b" * (20 if request.path == "/overflow" else 4))
            return response

        async with server(handler) as port:
            root = f"http://127.0.0.1:{port}"
            context, scope = scope_at(root, loopback=True)
            client = transport(
                scope,
                limits=TransportLimits(
                    max_response_bytes=16, max_header_bytes=256, max_headers=12, min_host_interval=0
                ),
            )
            for path, expected in [
                ("/long", TransportError.RESPONSE_TOO_LARGE),
                ("/overflow", TransportError.RESPONSE_TOO_LARGE),
                ("/header", TransportError.HTTP_FAILED),
                ("/headers", TransportError.HTTP_FAILED),
                ("/encoded", TransportError.CONTENT_ENCODING),
            ]:
                result = await client.get(context, root + path)
                assert result.error is expected and result.body == b"", path
            result = await client.get(context, root + "/exact")
            assert result.error is None and result.body == b"a" * 12 + b"b" * 4

    asyncio.run(exercise())


def test_connection_and_total_timeout() -> None:
    async def exercise() -> None:
        finished = asyncio.Event()

        async def handler(request: web.Request) -> web.StreamResponse:
            response = web.StreamResponse()
            await response.prepare(request)
            await finished.wait()
            return response

        async with server(handler) as port:
            root = f"http://127.0.0.1:{port}/"
            context, scope = scope_at(root, loopback=True)
            try:
                result = await transport(
                    scope, limits=TransportLimits(total_timeout=0.08, min_host_interval=0)
                ).get(context, root)
                assert result.error is TransportError.TIMEOUT and result.body == b""
            finally:
                finished.set()

            dns_root = f"http://slow.example.test:{port}/"
            context, scope = scope_at(dns_root, loopback=True)

            async def load(_: TargetContext) -> TargetScope:
                return scope

            async def slow_dns(host: str, service: int) -> list[str]:
                await asyncio.sleep(10)
                return ["127.0.0.1"]

            result = await HTTPTransport(
                load, lookup=slow_dns, limits=TransportLimits(connect_timeout=0.05, total_timeout=1)
            ).get(context, dns_root)
            assert result.error is TransportError.CONNECT_TIMEOUT

    asyncio.run(exercise())


def test_concurrency_and_host_pacing() -> None:
    async def exercise() -> None:
        release = asyncio.Event()
        initial = asyncio.Event()
        starts = []
        active = peak = 0

        async def handler(_: web.Request) -> web.Response:
            nonlocal active, peak
            active += 1
            peak = max(peak, active)
            starts.append(monotonic())
            if active == 2:
                initial.set()
            await release.wait()
            active -= 1
            return web.Response()

        async with server(handler) as port:
            root = f"http://127.0.0.1:{port}/"
            context, scope = scope_at(root, loopback=True)
            client = transport(
                scope, limits=TransportLimits(max_concurrency=2, min_host_interval=0.07)
            )
            pending = asyncio.gather(*(client.get(context, root) for _ in range(4)))
            try:
                await asyncio.wait_for(initial.wait(), timeout=2)
                assert len(starts) == 2
            finally:
                release.set()
            results = await pending
            assert all(result.error is None for result in results)
            assert peak == 2 and len(starts) == 4
            assert all(right - left >= 0.045 for left, right in pairwise(starts))

    asyncio.run(exercise())


@pytest.mark.parametrize(
    ("redirects", "budget", "expected", "hits"),
    [
        (0, 5, TransportError.REDIRECT_LIMIT, 1),
        (5, 2, TransportError.BUDGET_EXHAUSTED, 2),
        (1, 5, TransportError.REDIRECT_LIMIT, 2),
    ],
)
def test_redirects_take_from_the_shared_request_budget(
    redirects: int, budget: int, expected: TransportError, hits: int
) -> None:
    async def exercise() -> None:
        received = 0

        async def handler(_: web.Request) -> web.Response:
            nonlocal received
            received += 1
            return web.Response(status=302, headers={"Location": f"/next/{received}"})

        async with server(handler) as port:
            root = f"http://127.0.0.1:{port}/"
            context, scope = scope_at(root, loopback=True)
            client = transport(
                scope,
                limits=TransportLimits(
                    request_budget=budget, max_redirects=redirects, min_host_interval=0
                ),
            )
            result = await client.get(context, root)
            assert received == hits and result.error is expected
            if expected is TransportError.BUDGET_EXHAUSTED:
                exhausted = await client.get(context, root + "again")
                assert exhausted.error is expected and received == hits

    asyncio.run(exercise())


@pytest.mark.parametrize("reply", [b"", b"invalid HTTP response\r\n\r\n"])
def test_malformed_or_dropped_connection_does_not_retry(reply: bytes) -> None:
    async def exercise() -> None:
        requests = 0

        async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            nonlocal requests
            try:
                await reader.readuntil(b"\r\n\r\n")
                requests += 1
                writer.write(reply)
                await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        async with await asyncio.start_server(handler, "127.0.0.1", 0) as local:
            port = local.sockets[0].getsockname()[1]
            root = f"http://127.0.0.1:{port}/"
            context, scope = scope_at(root, loopback=True)
            result = await transport(scope).get(context, root)
            assert result.error is TransportError.HTTP_FAILED and requests == 1

    asyncio.run(exercise())


@pytest.mark.parametrize("case", ["archived", "other-host", "userinfo", "unapproved-subdomain"])
def test_initial_denial_precedes_dns(case: str) -> None:
    async def exercise() -> None:
        root = "http://fixture.example.test:8097/"
        context, scope = scope_at(root, loopback=True)

        async def load(_: TargetContext) -> TargetScope:
            if case == "archived":
                return replace(scope, target=replace(scope.target, status=Status.ARCHIVED))
            return scope

        async def lookup(host: str, port: int) -> list[str]:
            pytest.fail("An unauthorized URL reached DNS")

        urls = {
            "archived": root,
            "other-host": root.replace("fixture", "outside"),
            "userinfo": root.replace("fixture", "secret-user:secret-pass@fixture"),
            "unapproved-subdomain": root.replace("fixture", "sub.fixture"),
        }
        result = await HTTPTransport(load, lookup=lookup).get(context, urls[case])
        if case == "userinfo":
            assert result.error is TransportError.INVALID_URL
            assert "secret" not in repr(result)
        else:
            assert result.error is TransportError.SCOPE_DENIED

    asyncio.run(exercise())


def test_cancellation_releases_the_concurrency_slot() -> None:
    async def exercise() -> None:
        started, release = asyncio.Event(), asyncio.Event()

        async def handler(request: web.Request) -> web.Response:
            if request.path == "/slow":
                started.set()
                await release.wait()
            return web.Response(text="ok")

        async with server(handler) as port:
            root = f"http://127.0.0.1:{port}/"
            context, scope = scope_at(root, loopback=True)
            client = transport(
                scope, limits=TransportLimits(max_concurrency=1, min_host_interval=0)
            )
            pending = asyncio.create_task(client.get(context, root + "slow"))
            try:
                await asyncio.wait_for(started.wait(), timeout=2)
                pending.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await pending
                result = await asyncio.wait_for(client.get(context, root), timeout=2)
                assert result.status == 200 and result.body == b"ok"
            finally:
                release.set()

    asyncio.run(exercise())


@pytest.mark.parametrize(
    ("method", "fields", "expected"),
    [
        ("bearer", (("token", "abc-def="),), ("Authorization", "Bearer abc-def=")),
        ("api-key", (("X-API-Key", "secret"),), ("X-API-Key", "secret")),
        (
            "basic",
            (("username", "user"), ("password", "pass")),
            ("Authorization", "Basic dXNlcjpwYXNz"),
        ),
        ("headers", (("X-User", "user"), ("X-Password", "pass")), ("X-Password", "pass")),
        ("cookie", (("sid", "secret"),), ("Cookie", "sid=secret")),
    ],
)
def test_explicit_authentication_headers_only(
    method: str, fields: tuple[tuple[str, str], ...], expected: tuple[str, str]
) -> None:
    from apimap.domain.authentication import AuthMethod, Credentials

    async def exercise() -> None:
        hits = []

        async def handle(request: web.Request) -> web.Response:
            hits.append(request.headers.get(expected[0]))
            if method == "headers" and hits[-1] is not None:
                assert request.headers["X-User"] == "user"
            return web.Response(text="private body", headers={"X-Secret": "private header"})

        async with server(handle) as port:
            root = f"http://127.0.0.1:{port}/"
            context, scope = scope_at(root, loopback=True)
            client = transport(scope)
            result = await client.get_authenticated(
                context, root, Credentials(AuthMethod(method), fields)
            )
            assert result.status == 200 and result.error is None
            assert "private" not in repr(result)
            ordinary = await client.get(context, root)
            assert ordinary.status == 200
            assert hits == [expected[1], None]

    asyncio.run(exercise())


@pytest.mark.parametrize("authenticated", [False, True])
@pytest.mark.parametrize("redirected", [False, True])
@pytest.mark.parametrize("inspect_headers", [False, True])
def test_safe_redirect_metadata_for_both_get_response_types(
    authenticated: bool,
    redirected: bool,
    inspect_headers: bool,
) -> None:
    from apimap.domain.authentication import AuthMethod, Credentials

    async def exercise() -> None:
        hits = []

        async def handler(request: web.Request) -> web.Response:
            hits.append(request.path)
            if redirected and request.path == "/":
                return web.Response(
                    status=302, headers={"Location": "/private-login?private-query=1"}
                )
            return web.Response(status=200)

        async with server(handler) as port:
            root = f"http://127.0.0.1:{port}/"
            context, scope = scope_at(root, loopback=True)

            async def load(owner: TargetContext) -> TargetScope:
                assert owner == context
                return scope

            client = HTTPTransport(
                load, limits=TransportLimits(min_host_interval=0), inspect_headers=inspect_headers
            )
            result = (
                await client.get_authenticated(
                    context, root, Credentials(AuthMethod.BEARER, (("token", "fixture"),))
                )
                if authenticated
                else await client.get(context, root)
            )
            if authenticated:
                assert not hasattr(result, "redirects")
                if not inspect_headers:
                    assert "private-login" not in repr(result)
            assert result.status == 200 and result.error is None
            assert result.redirected is redirected
            assert hits == (["/", "/private-login"] if redirected else ["/"])

    asyncio.run(exercise())


def test_authenticated_redirect_rejects_other_origin_and_cleartext_dns_name() -> None:
    from apimap.domain.authentication import AuthMethod, Credentials

    async def exercise() -> None:
        hits = []
        credentials = Credentials(AuthMethod.BEARER, (("token", "fixture"),))

        async def destination(request: web.Request) -> web.Response:
            hits.append(request.path)
            return web.Response()

        async with server(destination) as dest_port:

            async def origin(request: web.Request) -> web.Response:
                assert request.headers["Authorization"] == "Bearer fixture"
                raise web.HTTPFound(f"http://127.0.0.1:{dest_port}/other")

            async with server(origin) as port:
                url = f"http://127.0.0.1:{port}/"
                context, scope = scope_at(url, loopback=True)
                result = await transport(scope).get_authenticated(context, url, credentials)
                assert result.error is TransportError.AUTH_REDIRECT and not hits
                dns_url = f"http://local.example.test:{port}/"
                context, scope = scope_at(dns_url, loopback=True)
                blocked = await transport(scope).get_authenticated(context, dns_url, credentials)
                assert blocked.error is TransportError.AUTH_TLS_REQUIRED

    asyncio.run(exercise())


def test_cumulative_body_budget_is_strict_and_survives_failed_reads() -> None:
    async def exercise() -> None:
        hits = []

        async def handle(request: web.Request) -> web.StreamResponse:
            hits.append(request.path)
            if request.path == "/small":
                return web.Response(body=b"a" * 6)
            response = web.StreamResponse()
            await response.prepare(request)
            await response.write(b"b" * 10)
            return response

        async with server(handle) as port:
            root = f"http://127.0.0.1:{port}/"
            context, scope = scope_at(root, loopback=True)

            async def load(_: TargetContext) -> TargetScope:
                return scope

            client = HTTPTransport(
                load, max_total_bytes=10, limits=TransportLimits(min_host_interval=0)
            )
            first = await client.get(context, root + "small")
            assert first.body == b"a" * 6 and client.downloaded_bytes == 6
            overflow = await client.get(context, root + "stream")
            assert overflow.error is TransportError.BYTE_BUDGET_EXHAUSTED
            assert overflow.body == b"" and client.downloaded_bytes == 10
            denied = await client.get(context, root + "small")
            assert denied.error is TransportError.BYTE_BUDGET_EXHAUSTED
            assert hits == ["/small", "/stream"]

    asyncio.run(exercise())


def test_declared_content_length_exceeding_cumulative_budget_never_reads_body(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def exercise() -> None:
        async def handle(request: web.Request) -> web.Response:
            return web.Response(body=b"x" * 11, headers={"Content-Length": "11"})

        async with server(handle) as port:
            root = f"http://127.0.0.1:{port}/"
            context, scope = scope_at(root, loopback=True)

            async def load(_: TargetContext) -> TargetScope:
                return scope

            client = HTTPTransport(
                load,
                max_total_bytes=10,
                limits=TransportLimits(max_response_bytes=100, min_host_interval=0),
            )
            body_reader = AsyncMock(side_effect=AssertionError("The body must not be read."))
            monkeypatch.setattr(StreamReader, "read", body_reader)
            result = await client.get(context, root)

            assert result.status == 200
            assert ("Content-Length", "11") in result.headers
            assert result.error is TransportError.BYTE_BUDGET_EXHAUSTED
            assert result.body == b""
            assert client.downloaded_bytes == 0
            body_reader.assert_not_called()

    asyncio.run(exercise())


def test_cumulative_budget_serializes_competing_requests_and_preserves_redirect_limits() -> None:
    async def exercise() -> None:
        async def handle(request: web.Request) -> web.Response:
            if request.path == "/redirect":
                raise web.HTTPFound("/body")
            return web.Response(body=b"x" * 6)

        async with server(handle) as port:
            root = f"http://127.0.0.1:{port}/"
            context, scope = scope_at(root, loopback=True)

            async def load(_: TargetContext) -> TargetScope:
                return scope

            client = HTTPTransport(
                load,
                max_total_bytes=10,
                limits=TransportLimits(min_host_interval=0, request_budget=3),
            )
            results = await asyncio.gather(
                client.get(context, root + "redirect"), client.get(context, root + "body")
            )
            assert [result.error for result in results] == [
                None,
                TransportError.BYTE_BUDGET_EXHAUSTED,
            ]
            assert client.downloaded_bytes == 6
            assert (
                await client.get(context, root + "body")
            ).error is TransportError.BUDGET_EXHAUSTED

    asyncio.run(exercise())


def test_options_preserves_method_on_redirect_and_captures_only_selected_headers() -> None:
    from apimap.domain.authentication import AuthMethod, Credentials

    async def exercise() -> None:
        hits: list[tuple[str, str | None]] = []
        admissions = 0

        async def handler(request: web.Request) -> web.Response:
            hits.append((request.method, request.headers.get("Authorization")))
            if request.path == "/start":
                return web.Response(status=303, headers={"Location": "/finish"})
            return web.Response(
                headers={
                    "Allow": "GET, OPTIONS",
                    "Content-Security-Policy": "default-src 'none'",
                    "Set-Cookie": "private-cookie",
                    "Authorization": "private-authorization",
                    "X-Secret": "private-extra",
                }
            )

        async with server(handler, methods="OPTIONS") as port:
            context, scope = scope_at(f"http://127.0.0.1:{port}/", loopback=True)

            async def load(owner: TargetContext) -> TargetScope:
                return scope

            async def admit() -> None:
                nonlocal admissions
                admissions += 1

            client = HTTPTransport(
                load,
                inspect_headers=True,
                admit_request=admit,
                limits=TransportLimits(min_host_interval=0),
            )
            response = await client.options(
                context,
                f"http://127.0.0.1:{port}/start",
                credentials=Credentials(AuthMethod.BEARER, (("token", "fixture-token"),)),
            )
            assert response.error is None and response.status == 200
            assert hits == [
                ("OPTIONS", "Bearer fixture-token"),
                ("OPTIONS", "Bearer fixture-token"),
            ]
            assert admissions == 2
            assert ("Allow", "GET, OPTIONS") in response.headers
            assert not any(
                key.lower() in ("set-cookie", "authorization", "x-secret")
                for key, _ in response.headers
            )
            assert "default-src" not in repr(response)

    asyncio.run(exercise())


def test_options_denies_cross_origin_credentials_and_retries() -> None:
    from apimap.domain.authentication import AuthMethod, Credentials

    async def exercise() -> None:
        attempts = []

        async def handler(request: web.Request) -> web.Response:
            attempts.append(request.path)
            return web.Response(status=302, headers={"Location": "http://outside.example.test/"})

        async with server(handler, methods="OPTIONS") as port:
            context, scope = scope_at(f"http://127.0.0.1:{port}/", loopback=True)

            async def load(owner: TargetContext) -> TargetScope:
                return scope

            client = HTTPTransport(load)
            response = await client.options(
                context,
                f"http://127.0.0.1:{port}/start",
                credentials=Credentials(AuthMethod.BEARER, (("token", "fixture-token"),)),
            )
            assert response.error == TransportError.AUTH_REDIRECT
            assert attempts == ["/start"]

    asyncio.run(exercise())
