"""Inspect bounded synthetic resources without a network or database."""

import asyncio

import pytest

from apimap.discovery.engine import discover
from apimap.discovery.inspection import inspect_resource
from apimap.domain.discovery import DiscoveryLimits, Resource, resolve_reference
from apimap.domain.discovery import DiscoveryMethod as M


@pytest.mark.parametrize(
    ("method", "body", "media", "paths"),
    [
        (
            M.ROOT,
            '<a href="/docs">Docs</a><script src="/app.js"></script><a href="/news">News</a>',
            "text/html",
            ["/docs", "/app.js"],
        ),
        (
            M.ROBOTS,
            "Sitemap: /map.xml\nDisallow: /api/private\nDisallow: /news",
            "text/plain",
            ["/map.xml", "/api/private"],
        ),
        (
            M.SITEMAP,
            "<urlset><url><loc>/api/users</loc></url></urlset>",
            "application/xml",
            ["/api/users"],
        ),
        (
            M.JAVASCRIPT,
            """fetch('/api/a');axios.post('/api/b');const x='/news';""",
            "application/javascript",
            ["/api/a", "/api/b"],
        ),
        (
            M.JAVASCRIPT,
            """const apiBase = "/api/v1"; fetch(url);""",
            "text/javascript",
            ["/api/v1"],
        ),
    ],
)
def test_inspection(method: M, body: str, media: str, paths: list[str]) -> None:
    results = inspect_resource(method, body.encode(), media, 100, 1)
    assert [item.value for item in results] == paths
    if method is M.JAVASCRIPT and len(results) == 2:
        assert results[0].method is None and results[1].method == "POST"


@pytest.mark.parametrize(
    ("method", "body", "media"),
    [
        (M.ROOT, b"", "image/png"),
        (M.ROBOTS, b"", "text/html"),
        (
            M.SITEMAP,
            b'<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><x>&e;</x>',
            "application/xml",
        ),
        (M.SITEMAP, b"<bad", "application/xml"),
        (M.SITEMAP, b"<x>" * 33 + b"</x>" * 33, "application/xml"),
        (M.SITEMAP, b"<x/>", "text/plain"),
        (M.JAVASCRIPT, b"\xff", "text/javascript"),
        (M.JAVASCRIPT, b"fetch('/api')", "text/plain"),
    ],
)
def test_bad_resources(method: M, body: bytes, media: str) -> None:
    with pytest.raises((ValueError, SyntaxError)):
        inspect_resource(method, body, media, 5, 1)


@pytest.mark.parametrize(
    "value",
    [
        "http://user:password@example.test/a",
        "javascript:alert(1)",
        "//user@example.test/",
        "/api\\admin",
        "#fragment",
        "/api/%2fadmin",
    ],
)
def test_reject_unsafe_references(value: str) -> None:
    assert resolve_reference("https://example.test/", value) is None


def test_resource_reference_keeps_query_and_drops_fragment() -> None:
    resolved = resolve_reference("https://example.test/", "/api/users?token=secret#fragment")
    assert resolved is not None
    assert resolved.text == "https://example.test/api/users?token=secret"


def test_methods_deduplicate_sources_and_preserve_unknown_methods() -> None:
    async def exercise() -> None:
        requests = []
        responses = {
            "/": ("text/html", '<a href="/api/users">docs</a><script src="/app.js"></script>'),
            "/robots.txt": ("text/plain", "Sitemap: /extra.xml\nDisallow: /api/users"),
            "/sitemap.xml": (
                "application/xml",
                "<urlset><url><loc>/api/users</loc></url></urlset>",
            ),
            "/extra.xml": ("application/xml", "<urlset/>"),
            "/app.js": ("text/javascript", "axios.get('/api/users'); fetch('/api/unknown');"),
        }

        async def fetch(url: str) -> Resource:
            requests.append(url)
            media, body = responses[url.removeprefix("https://example.test")]
            return Resource(url=url, content_type=media, body=body.encode())

        result = await discover(
            "https://example.test/",
            (M.ROOT, M.ROBOTS, M.SITEMAP, M.JAVASCRIPT),
            DiscoveryLimits(),
            fetch,
        )
        assert len(requests) == 5 and len(result.candidates) == 3
        unknown_users = next(c for c in result.candidates if len(c.sources) == 3)
        assert unknown_users.method is None
        assert any(c.method == "GET" for c in result.candidates)
        assert result.outcomes[M.JAVASCRIPT].status == "COMPLETED"

    asyncio.run(exercise())


def test_limits_and_independent_failure() -> None:
    async def exercise() -> None:
        async def fetch(url: str) -> Resource:
            if url.endswith("robots.txt"):
                return Resource(url=url, content_type="image/png", body=b"bad")
            return Resource(
                url=url,
                content_type="text/html",
                body=b'<a href="/api/a">A</a><a href="/api/b">B</a>',
            )

        result = await discover(
            "https://example.test/", (M.ROOT, M.ROBOTS), DiscoveryLimits(max_candidates=1), fetch
        )
        assert result.outcomes[M.ROBOTS].status == "FAILED"
        assert len(result.candidates) <= 1
        result = await discover(
            "https://example.test/",
            (M.ROOT, M.ROBOTS, M.SITEMAP, M.JAVASCRIPT),
            DiscoveryLimits(max_resources=1),
            fetch,
        )
        assert result.limited and result.resources == 1

    asyncio.run(exercise())


def test_discovery_dependency_boundaries() -> None:
    import ast
    import inspect

    from apimap.discovery import engine, inspection

    for module in (engine, inspection):
        imports: list[str] = []
        for node in ast.walk(ast.parse(inspect.getsource(module))):
            if isinstance(node, ast.Import):
                imports.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imports.append(node.module)
        assert not any(
            name.startswith(prefix)
            for name in imports
            for prefix in (
                "aiohttp",
                "httpx",
                "requests",
                "socket",
                "urllib",
                "sqlalchemy",
                "apimap.infrastructure",
                "apimap.cli",
            )
        )


def test_aggregate_budget_discards_crossing_response_and_stops_fetching() -> None:
    async def exercise() -> None:
        requests = []

        async def fetch(url: str) -> Resource:
            requests.append(url)
            if url.endswith("robots.txt"):
                return Resource(
                    url=url,
                    content_type="text/plain",
                    body=b"Disallow: /api/discarded\n#" + b"x" * 600,
                )
            return Resource(
                url=url,
                content_type="text/html",
                body=b'<a href="/api/retained">A</a>' + b"x" * 600,
            )

        origin = "https://example.test"
        result = await discover(
            origin + "/",
            (M.ROOT, M.ROBOTS, M.SITEMAP),
            DiscoveryLimits(max_total_bytes=1024, max_response_bytes=1024),
            fetch,
        )
        assert requests == [origin + "/", origin + "/robots.txt"]
        assert [candidate.url for candidate in result.candidates] == [origin + "/api/retained"]
        assert result.downloaded_bytes == 1024
        assert result.limited
        assert result.outcomes[M.ROBOTS].status == "FAILED"
        assert result.outcomes[M.SITEMAP].status == "SKIPPED"

    asyncio.run(exercise())
