"""Controlled local HTTP discovery with isolated PostgreSQL persistence."""

import asyncio
import json
import socket
from uuid import UUID, uuid4

import pytest
from aiohttp import web
from psycopg import errors
from sqlalchemy.engine import URL
from test_postgres import _connect
from test_postgres import postgres_url as postgres_url
from typer.testing import CliRunner

from apimap.application.catalog import Catalog, TargetChanges
from apimap.application.discovery import Discovery
from apimap.application.inventory import Inventory
from apimap.cli.app import create_app
from apimap.domain.discovery import Candidate, DiscoveryLimits
from apimap.domain.discovery import DiscoveryMethod as M
from apimap.domain.endpoints import ReviewStatus
from apimap.infrastructure.database.migration import upgrade_database
from apimap.infrastructure.database.session import DatabaseOptions
from apimap.shared.exceptions import InputError

pytestmark = pytest.mark.postgres


@pytest.fixture
def discovery_db(postgres_url: URL) -> URL:
    asyncio.run(upgrade_database(DatabaseOptions(postgres_url, 5, 1, 0)))
    return postgres_url


def test_discovery_inventory_sources_and_cli(discovery_db: URL) -> None:
    async def exercise() -> str:
        hits = []
        responses = {
            "/": (
                "text/html",
                '<script src="/app.js?token=secret#fragment-marker"></script>'
                '<script src="http://third.example/a.js">'
                '</script><a href="/api/users">docs</a><a href="/ordinary">page</a>',
            ),
            "/robots.txt": ("text/plain", "Sitemap: /extra.xml\nDisallow: /api/users"),
            "/sitemap.xml": (
                "application/xml",
                "<urlset><url><loc>/api/users</loc></url></urlset>",
            ),
            "/extra.xml": ("application/xml", "<urlset/>"),
            "/app.js": (
                "text/javascript",
                "axios.get('/api/users?token=secret#fragment-marker');"
                "fetch('/api/unknown'); axios.post('/api/other');",
            ),
        }

        async def handle(request: web.Request) -> web.Response:
            hits.append(request.path)
            if request.path == "/app.js":
                assert request.query_string == "token=secret"
            assert request.path in responses
            media, body = responses[request.path]
            return web.Response(text=body, content_type=media)

        app = web.Application()
        app.router.add_get("/{path:.*}", handle)
        runner = web.AppRunner(app)
        await runner.setup()

        with socket.create_server(("127.0.0.1", 0)) as listener:
            try:
                await web.SockSite(runner, listener).start()
                root = f"http://127.0.0.1:{listener.getsockname()[1]}/"
                catalog = Catalog.from_workspace()
                await catalog.create_project("Discovery", "discovery")
                await catalog.use_project("discovery")
                await catalog.create_target("local", root, None, False)
                edit = await catalog.plan_edit("local", TargetChanges(allow_loopback=True))
                await catalog.edit_target(edit, confirm_scope=True)
                inventory = Inventory.from_workspace()
                existing = await inventory.add("local", "GET", "/api/users")
                await inventory.review(existing.endpoint.id, ReviewStatus.REJECTED, "Keep rejected")
                service = Discovery.from_workspace()
                result = await service.execute(
                    "local", (M.ROOT, M.ROBOTS, M.SITEMAP, M.JAVASCRIPT), DiscoveryLimits()
                )
                assert result["status"] == "PARTIAL"  # rejected third-party asset
                assert result["endpoints_added"] == 1
                assert "token=secret" not in json.dumps(result)
                candidates = await service.list_candidates(UUID(str(result["id"])))
                assert any(c["method"] is None for c in candidates)
                assert "token=secret" not in json.dumps(candidates)
                projected = [
                    Candidate.model_validate(
                        {
                            key: value
                            for key, value in candidate.items()
                            if key in Candidate.model_fields
                        }
                    )
                    for candidate in candidates
                ]
                assert (
                    len(
                        next(
                            c
                            for c in projected
                            if c.method is None and c.url.endswith("/api/users")
                        ).sources
                    )
                    == 3
                )
                repeat = await service.execute(
                    "local", (M.ROOT, M.ROBOTS, M.SITEMAP, M.JAVASCRIPT), DiscoveryLimits()
                )
                assert repeat["endpoints_added"] == 0
                stored = await inventory.show(existing.endpoint.id)
                assert stored.entry.endpoint.review_status is ReviewStatus.REJECTED
                assert stored.entry.endpoint.review_note == "Keep rejected"
                assert len(stored.sources) == 2
                assert set(hits) == set(responses)
                return str(result["id"])
            finally:
                await runner.cleanup()

    identifier = asyncio.run(exercise())
    cli = CliRunner()
    app = create_app()
    assert cli.invoke(app, ["discover", "--help"]).exit_code == 0
    assert identifier in cli.invoke(app, ["discover", "list"]).output
    assert json.loads(cli.invoke(app, ["discover", "show", identifier]).output)["id"] == identifier
    candidates = json.loads(cli.invoke(app, ["discover", "candidates", identifier]).output)
    assert cli.invoke(app, ["discover", "candidate", candidates[0]["id"]]).exit_code == 0
    assert cli.invoke(app, ["discover", "show", str(uuid4())]).exit_code == 2
    with _connect(discovery_db) as db:
        projections = db.execute(
            "SELECT details::text FROM discovery_runs "
            "UNION ALL SELECT url || details::text FROM discovery_candidates "
            "UNION ALL SELECT source_location FROM endpoint_sources WHERE source_type = 'passive'"
        ).fetchall()
        for marker in ("token=secret", "fragment-marker"):
            assert all(marker not in str(value) for (value,) in projections)
        row = db.execute("SELECT project_id, target_id, id FROM discovery_runs LIMIT 1").fetchone()
        assert row
        with pytest.raises(errors.ForeignKeyViolation):
            db.execute(
                "INSERT INTO discovery_candidates "
                "(id,project_id,target_id,run_id,url,review_status,"
                "first_seen_at,last_seen_at,details) "
                "VALUES (%s,%s,%s,%s,'/wrong','pending',now(),now(),'{}')",
                (uuid4(), uuid4(), row[1], row[2]),
            )


def test_failed_and_cancelled_runs(discovery_db: URL, monkeypatch: pytest.MonkeyPatch) -> None:
    async def exercise() -> None:
        catalog = Catalog.from_workspace()
        await catalog.create_project("Test", "test")
        await catalog.use_project("test")
        await catalog.create_target("local", "http://127.0.0.1:1/", None, False)
        service = Discovery.from_workspace()
        # Default loopback policy prevents all network I/O.
        failed = await service.execute("local", (M.ROOT,), DiscoveryLimits())
        assert failed["status"] == "FAILED"
        from apimap.application import discovery

        async def cancelled(*args: object, **kwargs: object) -> None:
            raise asyncio.CancelledError

        monkeypatch.setattr(discovery, "discover", cancelled)
        with pytest.raises(asyncio.CancelledError):
            await service.execute("local", (M.ROOT,), DiscoveryLimits())
        assert (await service.list_runs())[0]["status"] == "CANCELLED"
        await catalog.archive_target("local")
        with pytest.raises(InputError):
            await service.execute("local", (M.ROOT,), DiscoveryLimits())

    asyncio.run(exercise())


def test_upgrade_from_milestone_four(postgres_url: URL) -> None:
    from alembic import command
    from sqlalchemy import Connection

    from apimap.infrastructure.database.migration import migration_config

    async def exercise() -> None:
        options = DatabaseOptions(postgres_url, 5, 1, 0)
        from apimap.infrastructure.database.session import open_database

        with migration_config() as config:

            def apply(connection: Connection) -> None:
                config.attributes["connection"] = connection
                command.upgrade(config, "0004_transport_policy")

            async with (
                open_database(options) as database,
                database.connection() as connection,
                connection.begin(),
            ):
                await connection.run_sync(apply)
        project_id, target_id = uuid4(), uuid4()
        with _connect(postgres_url) as db:
            db.execute(
                "INSERT INTO projects(id, slug, name) VALUES (%s, 'legacy', 'Legacy')",
                (project_id,),
            )
            db.execute(
                "INSERT INTO targets(id, project_id, name, root_url, root_hostname) "
                "VALUES (%s, %s, 'api', 'https://example.test/', 'example.test')",
                (target_id, project_id),
            )
        result = await upgrade_database(options)
        assert result.migration and result.migration.current == ("0012_authentication_redirects",)
        assert (await Catalog.from_workspace("legacy").target_scope("api")).target.id == target_id
        assert await Discovery.from_workspace("legacy").list_runs() == []

    asyncio.run(exercise())


@pytest.mark.parametrize("enabled", [False, True])
def test_subdomain_fetch_redirect_and_candidate_promotion(
    discovery_db: URL, monkeypatch: pytest.MonkeyPatch, enabled: bool
) -> None:
    async def exercise() -> None:
        hits = []
        root_host = "root.example.test"
        child_host = "child.root.example.test"
        unrelated_host = "other.example.test"
        loop = asyncio.get_running_loop()
        getaddrinfo = loop.getaddrinfo

        async def local_dns(host: str, port: int, **kwargs: int) -> object:
            assert host in {root_host, child_host}
            return await getaddrinfo("127.0.0.1", port, **kwargs)

        monkeypatch.setattr(loop, "getaddrinfo", local_dns)

        async def handle(request: web.Request) -> web.Response:
            hits.append((request.host, request.path))
            if request.path == "/":
                return web.Response(
                    text='<script src="/root.js"></script><script src="/redirect.js"></script>'
                    '<script src="/unrelated.js"></script>',
                    content_type="text/html",
                )
            if request.path == "/redirect.js":
                raise web.HTTPFound(f"http://{child_host}:{port}/child.js")
            if request.path == "/unrelated.js":
                raise web.HTTPFound(f"http://{unrelated_host}:{port}/other.js")
            routes = "axios.get('/api/shared');"
            if request.path == "/child.js":
                routes += "axios.get('/api/child-only');"
            return web.Response(text=routes, content_type="text/javascript")

        app = web.Application()
        app.router.add_get("/{path:.*}", handle)
        runner = web.AppRunner(app)
        await runner.setup()
        with socket.create_server(("127.0.0.1", 0)) as listener:
            try:
                port = listener.getsockname()[1]
                await web.SockSite(runner, listener).start()
                catalog = Catalog.from_workspace()
                await catalog.create_project("Review", "review")
                await catalog.use_project("review")
                await catalog.create_target("local", f"http://{root_host}:{port}/", None, enabled)
                edit = await catalog.plan_edit("local", TargetChanges(allow_loopback=True))
                await catalog.edit_target(edit, confirm_scope=True)
                from apimap.domain.scope import Category, Effect

                await catalog.add_rule("local", Effect.ALLOW, Category.HOST, unrelated_host, None)
                service = Discovery.from_workspace()
                result = await service.execute("local", (M.JAVASCRIPT,), DiscoveryLimits())
                assert (
                    (f"{child_host}:{port}", "/child.js") in hits
                    if enabled
                    else all(not host.startswith(child_host) for host, _ in hits)
                )
                assert all(not host.startswith(unrelated_host) for host, _ in hits)
                candidates = await service.list_candidates(UUID(str(result["id"])))
                expected = {f"http://{root_host}:{port}/api/shared"}
                if enabled:
                    expected |= {
                        f"http://{child_host}:{port}/api/shared",
                        f"http://{child_host}:{port}/api/child-only",
                    }
                assert {candidate["url"] for candidate in candidates} == expected
                inventory = await Inventory.from_workspace().entries()
                assert [entry.endpoint.operation.key.path for entry in inventory] == ["/api/shared"]
                assert result["endpoints_added"] == 1
            finally:
                await runner.cleanup()

    asyncio.run(exercise())


@pytest.mark.parametrize("interrupt", ["target", "project", "rollback"])
def test_midrun_archive_and_write_failure_leave_no_partial_inventory(
    discovery_db: URL, monkeypatch: pytest.MonkeyPatch, interrupt: str
) -> None:
    from apimap.infrastructure.database.discovery_models import DiscoveryRunRow
    from apimap.infrastructure.database.discovery_repository import DiscoveryRepository

    async def exercise() -> None:
        catalog = Catalog.from_workspace("review")
        await catalog.create_project("Review", "review")
        hits = []

        async def handle(request: web.Request) -> web.Response:
            hits.append(request.path)
            if request.path == "/":
                return web.Response(
                    text='<script src="/app.js"></script><script src="/next.js"></script>',
                    content_type="text/html",
                )
            if interrupt == "target":
                await catalog.archive_target("local")
            elif interrupt == "project":
                await catalog.archive_project("review")
            return web.Response(text="axios.get('/api/test');", content_type="text/javascript")

        async def fail_candidate_write(
            self: DiscoveryRepository, run: DiscoveryRunRow, candidates: tuple[Candidate, ...]
        ) -> None:
            assert candidates
            raise InputError("Injected persistence failure.")

        if interrupt == "rollback":
            monkeypatch.setattr(DiscoveryRepository, "save_candidates", fail_candidate_write)

        app = web.Application()
        app.router.add_get("/{path:.*}", handle)
        runner = web.AppRunner(app)
        await runner.setup()
        with socket.create_server(("127.0.0.1", 0)) as listener:
            try:
                await web.SockSite(runner, listener).start()
                await catalog.create_target(
                    "local", f"http://127.0.0.1:{listener.getsockname()[1]}/", None, False
                )
                edit = await catalog.plan_edit("local", TargetChanges(allow_loopback=True))
                await catalog.edit_target(edit, confirm_scope=True)
                service = Discovery.from_workspace("review")
                with pytest.raises(InputError):
                    await service.execute("local", (M.JAVASCRIPT,), DiscoveryLimits())
                runs = await service.list_runs()
                assert len(runs) == 1 and runs[0]["status"] == "FAILED"
                assert runs[0]["finished_at"] is not None
                assert await service.list_candidates(UUID(str(runs[0]["id"]))) == []
                if interrupt != "rollback":
                    assert hits == ["/", "/app.js"]
            finally:
                await runner.cleanup()

    asyncio.run(exercise())
    with _connect(discovery_db) as db:
        assert db.execute("SELECT count(*) FROM endpoints").fetchone() == (0,)
        assert db.execute("SELECT count(*) FROM endpoint_sources").fetchone() == (0,)
