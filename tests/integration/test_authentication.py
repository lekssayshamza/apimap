"""Authentication workflows against isolated PostgreSQL and loopback fixtures."""

import asyncio
import json
import socket
from uuid import uuid4

import pytest
from aiohttp import web
from alembic import command
from psycopg.errors import ForeignKeyViolation, UniqueViolation
from sqlalchemy import Connection
from sqlalchemy.engine import URL
from test_cli import run_cli
from test_postgres import _connect, _revision
from test_postgres import postgres_url as postgres_url
from typer.testing import CliRunner

from apimap.application.authentication import Authentication
from apimap.application.catalog import Catalog, TargetChanges
from apimap.application.inventory import Inventory
from apimap.cli.app import create_app
from apimap.domain.authentication import AuthMethod, Credentials
from apimap.domain.endpoints import ReviewStatus
from apimap.domain.scope import Category, Effect
from apimap.infrastructure.database.migration import migration_config
from apimap.infrastructure.database.session import DatabaseOptions, open_database
from apimap.infrastructure.workspace import resolve_workspace
from apimap.shared.exceptions import DatabaseError, InputError, ScopeError

pytestmark = pytest.mark.postgres
TOKEN = "unit-fixture-bearer-value"


def bearer(value: str = TOKEN) -> Credentials:
    return Credentials(AuthMethod.BEARER, (("token", value),))


@pytest.fixture
def ready_db(postgres_url: URL) -> URL:
    result = run_cli("init", "--mode", "external", "--non-interactive", "--yes")
    assert result.returncode == 0, result.stderr
    return postgres_url


async def setup_catalog(root: str = "https://example.test/") -> Catalog:
    catalog = Catalog.from_workspace()
    await catalog.create_project("Auth", "auth")
    await catalog.use_project("auth")
    await catalog.create_target("api", root, None, False)
    return catalog


def test_revision_upgrade_and_key_loss(postgres_url: URL) -> None:
    async def baseline() -> None:
        options = DatabaseOptions(postgres_url, 5, 1, 0)
        with migration_config() as config:

            def apply(connection: Connection) -> None:
                config.attributes["connection"] = connection
                command.upgrade(config, "0005_discovery")

            async with (
                open_database(options) as database,
                database.connection() as connection,
                connection.begin(),
            ):
                await connection.run_sync(apply)
        with _connect(postgres_url) as db:
            project_id = uuid4()
            db.execute(
                "INSERT INTO projects(id, slug, name) VALUES (%s, 'auth', 'Auth')", (project_id,)
            )
            db.execute(
                "INSERT INTO targets(id, project_id, name, root_url, root_hostname) "
                "VALUES (%s, %s, 'api', 'https://example.test/', 'example.test')",
                (uuid4(), project_id),
            )

    asyncio.run(baseline())
    assert _revision(postgres_url) == "0005_discovery"
    initialized = run_cli("init", "--mode", "external", "--non-interactive", "--yes")
    assert initialized.returncode == 0, initialized.stderr
    assert _revision(postgres_url) == "0012_authentication_redirects"
    paths = resolve_workspace()
    key_file = paths.credential_key_file
    key = key_file.read_bytes()
    inode = key_file.stat().st_ino
    asyncio.run(Authentication.from_workspace("auth").add("api", "reader", bearer()))
    initialized = run_cli("init", "--mode", "external", "--non-interactive", "--yes")
    assert initialized.returncode == 0 and key_file.stat().st_ino == inode
    assert key_file.read_bytes() == key
    key_file.unlink()
    diagnostic = run_cli("doctor")
    assert diagnostic.returncode == 2 and not key_file.exists()
    assert "Missing with encrypted credentials present" in diagnostic.stderr
    failed = run_cli("init", "--mode", "external", "--non-interactive", "--yes")
    assert failed.returncode == 2 and "cannot be recovered" in failed.stderr
    assert not key_file.exists()


def test_crud_and_ownership(ready_db: URL) -> None:
    async def exercise() -> None:
        catalog = await setup_catalog()
        await catalog.create_target("second", "https://second.example.test/", None, False)
        await catalog.create_project("Other", "other")
        service = Authentication.from_workspace()
        first = await service.add("api", "reader", bearer(), role="limited")
        second = await service.add("second", "reader", bearer("other-value"))
        with pytest.raises(InputError, match="already exists"):
            await service.add("api", "reader", bearer())
        with pytest.raises(InputError, match="ambiguous"):
            await service.show("reader")
        with pytest.raises(InputError, match="not found"):
            await Authentication.from_workspace("other").show(str(first.id))
        with pytest.raises(InputError, match="not found"):
            await service.show(str(first.id), "second")
        assert (await service.show("reader", "api")).role == "limited"

        with _connect(ready_db) as db:
            credential = db.execute(
                "SELECT ciphertext FROM encrypted_credentials WHERE profile_id = %s", (first.id,)
            ).fetchone()
            assert credential is not None and isinstance(credential[0], bytes)
            assert TOKEN.encode() not in credential[0]
            for profile, error in ((first.id, UniqueViolation), (second.id, ForeignKeyViolation)):
                with pytest.raises(error):
                    db.execute(
                        "INSERT INTO encrypted_credentials "
                        "(id,project_id,target_id,profile_id,version,nonce,ciphertext) "
                        "SELECT %s,project_id,target_id,%s,version,nonce,ciphertext "
                        "FROM encrypted_credentials WHERE profile_id = %s",
                        (uuid4(), profile, first.id),
                    )
        assert (await service.update(str(first.id), role="review")).role == "review"
        with pytest.raises(InputError, match="method differs"):
            await service.update(
                str(first.id),
                role="failed update",
                credentials=Credentials(AuthMethod.COOKIE, (("sid", "new"),)),
            )
        with _connect(ready_db) as db:
            current = db.execute(
                "SELECT ciphertext FROM encrypted_credentials WHERE profile_id = %s", (first.id,)
            ).fetchone()
            assert current == credential
        assert (await service.show(str(first.id))).role == "review"
        with _connect(ready_db) as db:
            db.execute(
                "ALTER TABLE encrypted_credentials ADD CONSTRAINT fixture_reject_updates "
                "CHECK (updated_at = created_at)"
            )
        with pytest.raises(DatabaseError):
            await service.update(
                str(first.id), role="rolled back", credentials=bearer("replacement-value")
            )
        assert (await service.show(str(first.id))).role == "review"
        with _connect(ready_db) as db:
            assert (
                db.execute(
                    "SELECT ciphertext FROM encrypted_credentials WHERE profile_id = %s",
                    (first.id,),
                ).fetchone()
                == credential
            )
            db.execute("ALTER TABLE encrypted_credentials DROP CONSTRAINT fixture_reject_updates")
        await service.update(str(first.id), credentials=bearer("replacement-value"))
        with _connect(ready_db) as db:
            current = db.execute(
                "SELECT ciphertext FROM encrypted_credentials WHERE profile_id = %s", (first.id,)
            ).fetchone()
            assert current != credential
        await service.delete(first.id)
        with _connect(ready_db) as db:
            assert db.execute(
                "SELECT count(*) FROM encrypted_credentials WHERE profile_id = %s", (first.id,)
            ).fetchone() == (0,)
        await catalog.archive_target("second")
        with pytest.raises(InputError, match="archived"):
            await service.update(str(second.id), credentials=bearer())
        with pytest.raises(InputError, match="archived"):
            await service.add("second", "new", bearer())
        plan = await catalog.prepare_deletion(target="second")
        assert (plan.profile_count, plan.credential_count) == (1, 1)
        await catalog.delete(plan, plan.resource.id)
        await service.add("api", "third", bearer())
        await catalog.archive_project("auth")
        with pytest.raises(InputError, match="archived"):
            await service.add("api", "new", bearer())
        plan = await catalog.prepare_deletion(project="auth")
        assert (plan.profile_count, plan.credential_count) == (1, 1)
        await catalog.delete(plan, plan.resource.id)
        with _connect(ready_db) as db:
            assert db.execute("SELECT count(*) FROM encrypted_credentials").fetchone() == (0,)
            actions = db.execute(
                "SELECT action FROM audit_events WHERE profile_id = %s", (first.id,)
            )
            assert set(actions.fetchall()) == {
                ("auth.profile_created",),
                ("auth.metadata_updated",),
                ("auth.credentials_replaced",),
                ("auth.profile_deleted",),
            }

    asyncio.run(exercise())


def test_cli_masking_and_confirmation(ready_db: URL, monkeypatch: pytest.MonkeyPatch) -> None:
    from apimap.cli.commands import authentication

    asyncio.run(setup_catalog())
    monkeypatch.setattr(authentication, "_require_interactive_credentials", lambda: None)
    runner = CliRunner()
    app = create_app()
    for name in ("add", "list", "show", "update", "delete", "test"):
        result = runner.invoke(app, ["auth", name, "--help"])
        assert result.exit_code == 0
    invalid = runner.invoke(
        app,
        ["--verbose", "auth", "add", "--target", "api"],
        input="reader\nbearer\n\n\ninvalid secret\n",
    )
    assert invalid.exit_code == 2 and "invalid secret" not in invalid.output
    result = runner.invoke(
        app, ["auth", "add", "--target", "api"], input=f"reader\nbearer\nreadonly\n\n{TOKEN}\n"
    )
    assert result.exit_code == 0 and TOKEN not in result.output
    result = runner.invoke(app, ["auth", "show", "reader", "--json"])
    assert result.exit_code == 0 and TOKEN not in result.output
    profile = json.loads(result.output)
    assert profile["role"] == "readonly"
    result = runner.invoke(
        app,
        ["--verbose", "auth", "update", "reader", "--replace-credentials"],
        input="replacement-secret\n",
    )
    assert result.exit_code == 0 and "replacement-secret" not in result.output
    result = runner.invoke(app, ["auth", "test", "reader", "--endpoint", "GET /me"])
    assert result.exit_code == 2 and "--confirm-authorized" in result.output
    result = runner.invoke(app, ["auth", "delete", "reader", "--confirm", str(uuid4())])
    assert result.exit_code == 2
    result = runner.invoke(app, ["auth", "delete", "reader", "--confirm", profile["id"]])
    assert result.exit_code == 0


def test_approved_authentication_flow(ready_db: URL, caplog: pytest.LogCaptureFixture) -> None:
    async def exercise() -> None:
        requests = []
        status = 200

        async def handle(request: web.Request) -> web.Response:
            requests.append((request.path, request.headers.get("Authorization")))
            if request.path == "/me":
                raise web.HTTPFound("/verified?trace=value")
            return web.Response(
                status=status, text="body-secret", headers={"X-Token": "header-secret"}
            )

        app = web.Application()
        app.router.add_get("/{path:.*}", handle)
        runner = web.AppRunner(app)
        await runner.setup()
        with socket.create_server(("127.0.0.1", 0)) as listener:
            try:
                await web.SockSite(runner, listener).start()
                root = f"http://127.0.0.1:{listener.getsockname()[1]}/"
                catalog = await setup_catalog(root)
                edit = await catalog.plan_edit("api", TargetChanges(allow_loopback=True))
                await catalog.edit_target(edit, confirm_scope=True)
                service = Authentication.from_workspace()
                reader = await service.add("api", "reader", bearer())
                await service.add("api", "other", bearer("separate-token"))
                inventory = Inventory.from_workspace()
                entry = await inventory.add("api", "GET", "/me")
                for endpoint in ("GET /absent", "GET /me", "POST /me", "GET /{id}"):
                    with pytest.raises(InputError):
                        await service.test("reader", endpoint, authorized=True)
                assert requests == []
                await inventory.review(entry.endpoint.id, ReviewStatus.APPROVED)
                for status, interpretation in [
                    (200, "accepted"),
                    (401, "rejected"),
                    (403, "forbidden"),
                    (418, "outcome"),
                ]:
                    result = await service.test("reader", "GET /me", authorized=True)
                    assert result.status == status and result.error is None
                    assert interpretation in result.interpretation
                    assert all(
                        marker not in repr(result)
                        for marker in (TOKEN, "body-secret", "header-secret")
                    )
                assert (
                    requests == [("/me", f"Bearer {TOKEN}"), ("/verified", f"Bearer {TOKEN}")] * 4
                )
                await service.test("other", "GET /me", authorized=True)
                assert requests[-1] == ("/verified", "Bearer separate-token")
                await catalog.add_rule("api", Effect.EXCLUDE, Category.PATH, "/me", None)
                with pytest.raises(ScopeError):
                    await service.test("reader", "GET /me", authorized=True)
                await catalog.archive_target("api")
                with pytest.raises(InputError, match="archived"):
                    await service.test("reader", "GET /me", authorized=True)
                assert len(requests) == 10
                with _connect(ready_db) as db:
                    assert db.execute(
                        "SELECT count(*) FROM audit_events WHERE action='auth.test_executed' "
                        "AND profile_id=%s",
                        (reader.id,),
                    ).fetchone() == (4,)
            finally:
                await runner.cleanup()

    asyncio.run(exercise())
    assert all(marker not in caplog.text for marker in (TOKEN, "body-secret", "header-secret"))


def test_concurrent_init_preserves_a_single_key(postgres_url: URL) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    barrier = Barrier(2)

    def initialize(_: int) -> tuple[int, str]:
        barrier.wait(timeout=10)
        result = run_cli("init", "--mode", "external", "--non-interactive", "--yes")
        return result.returncode, result.stderr

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(initialize, range(2)))
    assert any(code == 0 for code, _ in results)
    assert all(code == 0 or "configuration update is running" in error for code, error in results)
    path = resolve_workspace().credential_key_file
    key = path.read_bytes()
    inode = path.stat().st_ino
    repeated = run_cli("init", "--mode", "external", "--non-interactive", "--yes")
    assert repeated.returncode == 0
    assert path.read_bytes() == key and path.stat().st_ino == inode
    assert _revision(postgres_url) == "0012_authentication_redirects"
