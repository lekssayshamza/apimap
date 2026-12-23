"""Deterministic bounded traversal and conservative validation with injected resources."""

import asyncio

import pytest

from apimap.discovery.engine import discover
from apimap.discovery.inspection import inspect_resource
from apimap.domain.discovery import DiscoveryLimits, DiscoveryMethod, Resource
from apimap.domain.urls import parse_url


def test_breadth_first_traversal_forms_sources_and_get_validation() -> None:
    async def exercise() -> None:
        hits = []
        pages = {
            "/": (
                "text/html",
                '<a href="/a">a</a><a href="/b">b</a><a href="/a#dup">dup</a>'
                '<a href="https://external.test/x">outside</a><script src="/root.js"></script>'
                '<form action="/form"></form><form action="/post" method="post"></form>'
                '<form action="/dialog" method="dialog"></form>',
            ),
            "/a": (
                "text/html",
                '<a href="/">cycle</a><a href="/deep">deep</a>'
                '<script src="/other.js"></script><script src="https://third.test/lib.js"></script>',
            ),
            "/b": ("text/html", '<a href="/deep">dup</a>'),
            "/deep": ("text/html", '<a href="/too-deep">later</a>'),
            "/root.js": (
                "text/javascript",
                "axios.get('/api/shared');axios.post('/api/write');"
                "fetch('/api/unknown');axios.get('/form');",
            ),
            "/other.js": ("text/javascript", "axios.get('/api/shared');axios.get('/api/missing');"),
            "/api/shared": ("application/json", "{}"),
            "/api/missing": ("text/plain", "missing"),
        }

        async def fetch(url: str) -> Resource:
            parsed = parse_url(url)
            hits.append(parsed.path)
            media, text = pages[parsed.path]
            return Resource(
                url=url,
                content_type=media,
                body=text.encode(),
                status=404 if parsed.path.endswith("missing") else 200,
            )

        result = await discover(
            "https://root.test/",
            (DiscoveryMethod.CRAWL, DiscoveryMethod.JAVASCRIPT, DiscoveryMethod.VALIDATE),
            DiscoveryLimits(max_resources=30),
            fetch,
        )
        assert hits == [
            "/",
            "/a",
            "/b",
            "/deep",
            "/root.js",
            "/other.js",
            "/api/shared",
            "/api/missing",
        ]
        shared = next(c for c in result.candidates if c.url.endswith("/api/shared"))
        assert len(shared.sources) == 2
        assert shared.validation and shared.validation.status == 200
        missing = next(c for c in result.candidates if c.url.endswith("/api/missing"))
        assert missing.validation and missing.validation.status == 404
        forms = [c for c in result.candidates if c.category == "form"]
        assert {c.method for c in forms} == {"GET", "POST", None}
        assert all(c.validation is None for c in forms)
        assert not any(c.category == "navigation" for c in result.candidates)
        assert result.limited  # link beyond depth two

    asyncio.run(exercise())


@pytest.mark.parametrize(
    ("limit", "expected"),
    [
        (DiscoveryLimits(max_depth=0), ["/"]),
        (DiscoveryLimits(max_pages=2), ["/", "/a"]),
        (DiscoveryLimits(max_resources=1), ["/"]),
    ],
)
def test_crawl_bounds(limit: DiscoveryLimits, expected: list[str]) -> None:
    async def exercise() -> None:
        hits = []

        async def fetch(url: str) -> Resource:
            hits.append(parse_url(url).path)
            return Resource(
                url=url, content_type="text/html", body=b'<a href="/a">a</a><a href="/b">b</a>'
            )

        result = await discover("https://root.test/", (DiscoveryMethod.CRAWL,), limit, fetch)
        assert hits == expected and result.limited

    asyncio.run(exercise())


def test_html_forms_and_malformed_markup() -> None:
    refs = inspect_resource(
        DiscoveryMethod.CRAWL,
        b'<form action="/read"><input name="secret" value="sensitive">'
        b'<form method="POST" action="/write"><a href="/page">unclosed',
        "text/html",
        50,
        1,
    )
    assert [(r.value, r.method) for r in refs if r.category == "form"] == [
        ("/read", "GET"),
        ("/write", "POST"),
    ]
    assert all("sensitive" not in repr(r) for r in refs)


@pytest.mark.parametrize(
    ("status", "error"),
    [
        (200, None),
        (401, None),
        (403, None),
        (404, None),
        (405, None),
        (429, None),
        (503, None),
        (0, "TIMEOUT"),
    ],
)
def test_validation_records_observation_without_inference(status: int, error: str | None) -> None:
    async def exercise() -> None:
        async def fetch(url: str) -> Resource:
            if url.endswith("/"):
                return Resource(
                    url=url, content_type="text/html", body=b'<script src="/app.js"></script>'
                )
            if url.endswith(".js"):
                return Resource(
                    url=url, content_type="text/javascript", body=b"axios.get('/api/value');"
                )
            return Resource(
                url=url,
                content_type="application/json",
                body=b"private-response",
                status=status,
                error=error,
            )

        result = await discover(
            "https://root.test/",
            (DiscoveryMethod.JAVASCRIPT, DiscoveryMethod.VALIDATE),
            DiscoveryLimits(),
            fetch,
        )
        candidate = result.candidates[0]
        assert candidate.validation is not None
        assert candidate.validation.outcome == ("transport_error" if error else "http_response")
        assert candidate.validation.status == (None if error else status)
        assert "private-response" not in result.model_dump_json()

    asyncio.run(exercise())


def test_dynamic_js_paths_are_not_treated_as_concrete_gets() -> None:
    refs = inspect_resource(
        DiscoveryMethod.JAVASCRIPT,
        b"axios.get('/api/' + userId); fetch('/api/' + other, {method:'GET'});",
        "text/javascript",
        50,
        1,
    )
    assert refs == []


def test_asset_and_response_limits() -> None:
    async def exercise() -> None:
        hits = []

        async def fetch(url: str) -> Resource:
            hits.append(url)
            if url.endswith("/"):
                return Resource(
                    url=url,
                    content_type="text/html",
                    body=b'<script src="/a.js"></script><script src="/b.js"></script>',
                )
            return Resource(url=url, content_type="text/javascript", body=b"x" * 1025)

        result = await discover(
            "https://root.test/",
            (DiscoveryMethod.CRAWL, DiscoveryMethod.JAVASCRIPT),
            DiscoveryLimits(max_assets=1, max_response_bytes=1024),
            fetch,
        )
        assert hits == ["https://root.test/", "https://root.test/a.js"]
        assert result.limited and not result.candidates

    asyncio.run(exercise())


def test_validation_repeats_crawl_get_and_counts_trailing_skips() -> None:
    async def exercise() -> None:
        hits = []

        async def fetch(url: str) -> Resource:
            path = parse_url(url).path
            hits.append(path)
            if path == "/":
                body = b'<a href="/api/value">page</a><script src="/app.js"></script>'
                media = "text/html"
            elif path == "/app.js":
                body = b"axios.get('/api/value');axios.post('/write');fetch('/unknown');"
                media = "text/javascript"
            else:
                body, media = b"ok", "text/html"
            return Resource(url=url, content_type=media, body=body)

        result = await discover(
            "https://root.test/",
            (DiscoveryMethod.CRAWL, DiscoveryMethod.JAVASCRIPT, DiscoveryMethod.VALIDATE),
            DiscoveryLimits(),
            fetch,
        )
        assert hits.count("/api/value") == 2
        outcome = result.outcomes[DiscoveryMethod.VALIDATE]
        assert (outcome.status, outcome.resources, outcome.errors, outcome.skipped) == (
            "COMPLETED",
            1,
            0,
            3,
        )

    asyncio.run(exercise())


@pytest.mark.parametrize(
    ("resources", "expected", "counts"),
    [
        (2, "SKIPPED", (0, 0, 4)),
        (3, "PARTIAL", (1, 0, 3)),
        (4, "PARTIAL", (1, 1, 2)),
        (5, "PARTIAL", (1, 1, 2)),
    ],
)
def test_mixed_observations_and_exhaustion(
    resources: int, expected: str, counts: tuple[int, int, int]
) -> None:
    async def exercise() -> None:
        async def fetch(url: str) -> Resource:
            if url.endswith("/"):
                return Resource(
                    url=url,
                    content_type="text/html",
                    body=b'<script src="/app.js"></script><form action="/form"></form>',
                )
            if url.endswith(".js"):
                return Resource(
                    url=url,
                    content_type="text/javascript",
                    body=(
                        b"axios.get('/ok');axios.get('/bad');axios.post('/write');axios.get('/form');"
                    ),
                )
            return Resource(
                url=url,
                content_type="text/plain",
                body=b"",
                status=0 if url.endswith("/bad") else 200,
                error="TIMEOUT" if url.endswith("/bad") else None,
            )

        result = await discover(
            "https://root.test/",
            (DiscoveryMethod.CRAWL, DiscoveryMethod.JAVASCRIPT, DiscoveryMethod.VALIDATE),
            DiscoveryLimits(max_resources=resources),
            fetch,
        )
        outcome = result.outcomes[DiscoveryMethod.VALIDATE]
        # The GET form and JS form reference merge, then form exclusion takes precedence.
        assert (outcome.resources, outcome.errors, outcome.skipped) == counts
        assert outcome.status == expected
        assert result.resources <= resources
        for candidate in result.candidates:
            observation = candidate.validation
            if observation is not None and observation.outcome == "budget_limited":
                assert observation.reason == "request_budget"

    asyncio.run(exercise())


@pytest.mark.parametrize(
    ("failure", "outcome", "reason", "status"),
    [
        ("BYTE_BUDGET_EXHAUSTED", "budget_limited", "byte_budget", "SKIPPED"),
        ("BUDGET_EXHAUSTED", "budget_limited", "request_budget", "SKIPPED"),
        ("TIMEOUT", "transport_error", None, "FAILED"),
    ],
)
def test_explicit_limit_reasons_and_error_only_accounting(
    failure: str, outcome: str, reason: str | None, status: str
) -> None:
    async def exercise() -> None:
        checkpoints = []

        async def fetch(url: str) -> Resource:
            if url.endswith("/"):
                return Resource(
                    url=url, content_type="text/html", body=b'<script src="/app.js"></script>'
                )
            if url.endswith(".js"):
                return Resource(
                    url=url,
                    content_type="text/javascript",
                    body=b"axios.get('/bad');axios.post('/write');",
                )
            return Resource(url=url, content_type="", body=b"", status=0, error=failure)

        async def progress(result: object) -> None:
            checkpoints.append(result)

        result = await discover(
            "https://root.test/",
            (DiscoveryMethod.JAVASCRIPT, DiscoveryMethod.VALIDATE),
            DiscoveryLimits(),
            fetch,
            checkpoint=progress,
        )
        observation = result.candidates[0].validation
        assert observation and (observation.outcome, observation.reason) == (outcome, reason)
        counts = result.outcomes[DiscoveryMethod.VALIDATE]
        assert counts.status == status
        assert (counts.resources, counts.errors, counts.skipped) == (
            (0, 1, 1) if failure == "TIMEOUT" else (0, 0, 2)
        )
        assert len(checkpoints) == 4  # two resources, one attempted GET, final counters

    asyncio.run(exercise())
