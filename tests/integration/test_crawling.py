"""Controlled loopback crawling, database observations, cancellation and live scope."""

import asyncio
import socket
from uuid import UUID

import pytest
from aiohttp import web
from sqlalchemy.engine import URL
from test_discovery import discovery_db as discovery_db
from test_postgres import _connect
from test_postgres import postgres_url as postgres_url
from typer.testing import CliRunner

from apimap.application.catalog import Catalog, TargetChanges
from apimap.application.discovery import Discovery
from apimap.application.inventory import Inventory
from apimap.cli.app import create_app
from apimap.domain.catalog import TargetContext
from apimap.domain.discovery import DiscoveryLimits
from apimap.domain.discovery import DiscoveryMethod as M
from apimap.domain.endpoints import ReviewStatus
from apimap.domain.scope import Category, Effect, TargetScope
from apimap.shared.exceptions import InputError

pytestmark = pytest.mark.postgres


@pytest.mark.parametrize("interrupt", ["none", "archive", "cancel"])
def test_crawl_observations_and_progress(
    discovery_db: URL, interrupt: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def exercise() -> None:
        hits = []
        catalog = Catalog.from_workspace()
        await catalog.create_project("Crawl", "crawl")
        await catalog.use_project("crawl")

        async def handle(request: web.Request) -> web.Response:
            assert request.method == "GET"
            assert "Authorization" not in request.headers and "Cookie" not in request.headers
            hits.append(request.path)
            if request.path == "/":
                return web.Response(
                    text='<a href="/page?token=secret#frag">page</a>'
                    '<a href="/excluded">excluded</a>'
                    '<a href="http://third.test/">external</a>'
                    '<a href="/redirect">redirect</a>'
                    '<form action="/form" method="get"></form>',
                    content_type="text/html",
                    headers={"Set-Cookie": "sid=hidden"},
                )
            if request.path == "/page":
                assert request.query["token"] == "secret"
                if interrupt == "archive":
                    await catalog.archive_target("api")
                return web.Response(
                    text='<script src="/app.js"></script>', content_type="text/html"
                )
            if request.path == "/redirect":
                raise web.HTTPFound("http://third.test/escape")
            if request.path == "/app.js":
                if interrupt == "cancel":
                    raise AssertionError("Cancelled before asset download")
                return web.Response(
                    text="axios.get('/api/ok');axios.get('/api/missing');"
                    "axios.post('/write');fetch('/unknown');axios.get('/form');",
                    content_type="text/javascript",
                )
            if request.path == "/api/ok":
                # A scope update before the next validation request must take effect.
                await catalog.add_rule("api", Effect.EXCLUDE, Category.PATH, "/api/missing", None)
                return web.Response(text="body-marker", headers={"X-Token": "header-marker"})
            raise AssertionError("Unexpected request")

        app = web.Application()
        app.router.add_get("/{path:.*}", handle)
        runner = web.AppRunner(app)
        await runner.setup()
        with socket.create_server(("127.0.0.1", 0)) as listener:
            try:
                await web.SockSite(runner, listener).start()
                await catalog.create_target(
                    "api", f"http://127.0.0.1:{listener.getsockname()[1]}/", None, False
                )
                await catalog.edit_target(
                    await catalog.plan_edit("api", TargetChanges(allow_loopback=True)),
                    confirm_scope=True,
                )
                await catalog.add_rule("api", Effect.EXCLUDE, Category.PATH, "/excluded", None)
                inventory = Inventory.from_workspace()
                existing = await inventory.add("api", "GET", "/api/ok")
                await inventory.review(existing.endpoint.id, ReviewStatus.REJECTED, "Retain note")
                service = Discovery.from_workspace()
                if interrupt == "cancel":
                    original = service.transport_scope
                    reads = 0

                    async def cancel_scope(context: TargetContext) -> TargetScope:
                        nonlocal reads
                        reads += 1
                        if reads > 4:
                            raise asyncio.CancelledError
                        return await original(context)

                    monkeypatch.setattr(service, "transport_scope", cancel_scope)
                    with pytest.raises(asyncio.CancelledError):
                        await service.execute(
                            "api",
                            (M.CRAWL, M.JAVASCRIPT, M.VALIDATE),
                            DiscoveryLimits(max_resources=25),
                        )
                elif interrupt == "archive":
                    with pytest.raises(InputError):
                        await service.execute(
                            "api",
                            (M.CRAWL, M.JAVASCRIPT, M.VALIDATE),
                            DiscoveryLimits(max_resources=25),
                        )
                else:
                    result = await service.execute(
                        "api",
                        (M.CRAWL, M.JAVASCRIPT, M.VALIDATE),
                        DiscoveryLimits(max_resources=25),
                    )
                    assert result["status"] == "PARTIAL"
                    stored = await inventory.show(existing.endpoint.id)
                    assert stored.entry.endpoint.review_status is ReviewStatus.REJECTED
                    assert stored.entry.endpoint.review_note == "Retain note"
                    candidates = await service.list_candidates(UUID(str(result["id"])))
                    observed = next(c for c in candidates if str(c["url"]).endswith("/api/ok"))
                    assert observed["validation"] == {
                        "outcome": "http_response",
                        "reason": None,
                        "status": 200,
                        "content_type": "text/plain",
                        "error": None,
                    }
                    assert hits == ["/", "/page", "/redirect", "/app.js", "/api/ok"]
                runs = await service.list_runs()
                identifier = UUID(str(runs[0]["id"]))
                candidates = await service.list_candidates(identifier)
                assert candidates  # checkpoints survive controlled interruption
                if interrupt != "none":
                    assert runs[0]["status"] == (
                        "FAILED" if interrupt == "archive" else "CANCELLED"
                    )
            finally:
                await runner.cleanup()

    asyncio.run(exercise())
    with _connect(discovery_db) as db:
        records = db.execute(
            "SELECT details::text FROM discovery_runs UNION ALL "
            "SELECT details::text FROM discovery_candidates UNION ALL "
            "SELECT source_location FROM endpoint_sources"
        ).fetchall()
        assert all(
            marker not in str(records)
            for marker in ("token=secret", "body-marker", "header-marker")
        )
    if interrupt == "none":
        result = CliRunner().invoke(create_app(), ["discover", "run", "--help"])
        assert result.exit_code == 0 and "--max-depth" in result.output
        assert "--validate-get" in result.output
        for option, value in (("--max-depth", "6"), ("--max-pages", "101"), ("--max-assets", "21")):
            result = CliRunner().invoke(
                create_app(), ["discover", "run", "--target", "api", option, value]
            )
            assert result.exit_code == 2


@pytest.mark.parametrize("terminal", ["CANCELLED", "FAILED", "COMPLETED"])
@pytest.mark.parametrize("stage", ["checkpoint", "finish"])
def test_terminal_run_cannot_receive_late_progress(
    discovery_db: URL, monkeypatch: pytest.MonkeyPatch, terminal: str, stage: str
) -> None:
    from collections.abc import Awaitable, Callable
    from datetime import UTC, datetime

    from apimap.application import discovery as application
    from apimap.discovery.engine import Fetch
    from apimap.domain.discovery import (
        Candidate,
        CandidateSource,
        DiscoveryResult,
        RunStatus,
    )
    from apimap.infrastructure.database.discovery_repository import discovery_transaction

    async def exercise() -> None:
        catalog = Catalog.from_workspace()
        await catalog.create_project("Terminal", "terminal")
        await catalog.use_project("terminal")
        target = await catalog.create_target("api", "https://example.test/", None, False)
        service = Discovery.from_workspace()
        candidate = Candidate(
            url="https://example.test/api/a",
            method="GET",
            category="route",
            confidence="medium",
            sources=(
                CandidateSource(
                    method=M.CRAWL, resource="https://example.test/", extraction="fixture"
                ),
            ),
        )
        result = DiscoveryResult(
            candidates=(candidate,), outcomes={}, resources=1, downloaded_bytes=10, limited=False
        )

        async def inspect(
            root: str,
            methods: tuple[M, ...],
            limits: DiscoveryLimits,
            fetch: Fetch,
            checkpoint: Callable[[DiscoveryResult], Awaitable[None]],
        ) -> DiscoveryResult:
            await checkpoint(result)
            runs = await service.list_runs()
            identifier = UUID(str(runs[0]["id"]))
            async with discovery_transaction(service._options) as repository:
                row = await repository.run(target.project_id, identifier)
                assert row
                row.status = RunStatus(terminal)
                row.finished_at = datetime.now(UTC)
                row.details = {"sentinel": "terminal state"}
            if stage == "checkpoint":
                await checkpoint(result.model_copy(update={"resources": 2}))
            return result

        monkeypatch.setattr(application, "discover", inspect)
        with pytest.raises(InputError, match="no longer executable"):
            await service.execute("api", (M.CRAWL,), DiscoveryLimits())
        rows = await service.list_runs()
        assert rows[0]["status"] == terminal and rows[0]["sentinel"] == "terminal state"
        assert "resources" not in rows[0]
        with _connect(discovery_db) as db:
            assert db.execute("SELECT count(*) FROM endpoints").fetchone() == (0,)
            assert db.execute("SELECT count(*) FROM discovery_candidates").fetchone() == (1,)

    asyncio.run(exercise())


def test_candidate_checkpoints_update_only_changed_evidence(discovery_db: URL) -> None:
    from apimap.domain.discovery import Candidate, CandidateSource, RunStatus, Validation
    from apimap.infrastructure.database.discovery_repository import discovery_transaction

    async def exercise() -> None:
        catalog = Catalog.from_workspace()
        await catalog.create_project("Progress", "progress")
        await catalog.use_project("progress")
        target = await catalog.create_target("api", "https://example.test/", None, False)
        candidate = Candidate(
            url="https://example.test/api/a",
            method="GET",
            category="route",
            confidence="medium",
            sources=(
                CandidateSource(
                    method=M.CRAWL, resource="https://example.test/", extraction="fixture"
                ),
            ),
        )
        async with discovery_transaction(catalog._options) as repository:
            identifier = await repository.create_run(target, (M.CRAWL,), DiscoveryLimits())
        async with discovery_transaction(catalog._options) as repository:
            row = await repository.executable_run(target.project_id, identifier, pending=True)
            row.status = RunStatus.RUNNING
            await repository.save_candidates(row, (candidate,))

        def snapshot() -> tuple[object, ...]:
            with _connect(discovery_db) as db:
                row = db.execute(
                    "SELECT id, first_seen_at, last_seen_at, xmin::text, details "
                    "FROM discovery_candidates WHERE run_id=%s",
                    (identifier,),
                ).fetchone()
                assert row
                return row

        initial = snapshot()
        async with discovery_transaction(catalog._options) as repository:
            row = await repository.executable_run(target.project_id, identifier)
            await repository.save_candidates(row, (candidate,))
        assert snapshot() == initial
        changed = candidate.model_copy(
            update={"validation": Validation(outcome="http_response", status=200)}
        )
        async with discovery_transaction(catalog._options) as repository:
            row = await repository.executable_run(target.project_id, identifier)
            await repository.save_candidates(row, (changed,))
        updated = snapshot()
        assert updated[:2] == initial[:2]
        assert updated[2] != initial[2]
        assert updated[3] != initial[3]
        assert updated[4] != initial[4]

    asyncio.run(exercise())


def test_strict_byte_budget_at_discovery_transport_boundary(discovery_db: URL) -> None:
    async def exercise() -> None:
        hits = []

        async def handle(request: web.Request) -> web.StreamResponse:
            hits.append(request.path)
            if request.path == "/":
                return web.Response(
                    text='<a href="/big">big</a><a href="/later">later</a>',
                    content_type="text/html",
                )
            assert request.path == "/big"
            response = web.StreamResponse(headers={"Content-Type": "text/html"})
            await response.prepare(request)
            await response.write(b"x" * 2000)
            return response

        app = web.Application()
        app.router.add_get("/{path:.*}", handle)
        runner = web.AppRunner(app)
        await runner.setup()
        with socket.create_server(("127.0.0.1", 0)) as listener:
            try:
                await web.SockSite(runner, listener).start()
                catalog = Catalog.from_workspace()
                await catalog.create_project("Bytes", "bytes")
                await catalog.use_project("bytes")
                await catalog.create_target(
                    "api", f"http://127.0.0.1:{listener.getsockname()[1]}/", None, False
                )
                await catalog.edit_target(
                    await catalog.plan_edit("api", TargetChanges(allow_loopback=True)),
                    confirm_scope=True,
                )
                result = await Discovery.from_workspace().execute(
                    "api",
                    (M.CRAWL,),
                    DiscoveryLimits(max_total_bytes=1024),
                )
                assert hits == ["/", "/big"]
                assert result["downloaded_bytes"] == 1024 and result["limited"]
                assert result["status"] == "PARTIAL"
            finally:
                await runner.cleanup()

    asyncio.run(exercise())
