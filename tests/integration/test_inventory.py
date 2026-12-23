"""PostgreSQL-backed endpoint inventory, import, and review workflows."""

import json
from asyncio import gather, run
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from alembic import command
from psycopg import errors, sql
from sqlalchemy import Connection
from sqlalchemy.engine import URL
from test_cli import run_cli
from test_postgres import _connect, _revision
from test_postgres import postgres_url as postgres_url
from typer.testing import CliRunner

from apimap.application.catalog import Catalog
from apimap.application.inventory import Inventory
from apimap.cli.app import create_app
from apimap.domain.endpoints import ReviewStatus
from apimap.infrastructure.database.migration import migration_config, upgrade_database
from apimap.infrastructure.database.session import DatabaseOptions, open_database
from apimap.shared.exceptions import DatabaseError, InputError, ScopeError

pytestmark = pytest.mark.postgres


def _write(path: Path, paths: dict[str, object], *, version: str = "1") -> Path:
    path.write_text(
        json.dumps(
            {
                "openapi": "3.1.0",
                "info": {"title": "Test operations", "version": version},
                "servers": [{"url": "https://private-user:credential-marker@outside.example.test"}],
                "paths": paths,
            }
        ),
        encoding="utf-8",
    )
    return path


@pytest.fixture
def catalog_db(postgres_url: URL) -> URL:
    run(upgrade_database(DatabaseOptions(postgres_url, 5, 1, 0)))

    async def setup() -> None:
        catalog = Catalog.from_workspace()
        await catalog.create_project("Inventory Test", "inventory")
        await catalog.use_project("inventory")
        await catalog.create_target("api", "https://api.example.test/v1", None, False)
        await catalog.create_target("other", "https://other.example.test/", None, False)
        await catalog.create_project("Other Project", "secondary")
        await Catalog.from_workspace("secondary").create_target(
            "api", "https://second.example.test", None, False
        )

    run(setup())
    return postgres_url


def test_upgrade_from_populated_milestone_2_database(postgres_url: URL) -> None:
    options = DatabaseOptions(postgres_url, 5, 1, 0)

    async def baseline() -> None:
        with migration_config() as config:

            def apply(connection: Connection) -> None:
                config.attributes["connection"] = connection
                command.upgrade(config, "0002_catalog")

            async with (
                open_database(options) as database,
                database.connection() as connection,
                connection.begin(),
            ):
                await connection.run_sync(apply)

    run(baseline())
    project_id, target_id = uuid4(), uuid4()
    with _connect(postgres_url) as db:
        db.execute(
            "INSERT INTO projects(id, slug, name) VALUES (%s, 'legacy', 'Legacy')", (project_id,)
        )
        db.execute(
            "INSERT INTO targets(id, project_id, name, root_url, root_hostname) "
            "VALUES (%s, %s, 'api', 'https://example.test/', 'example.test')",
            (target_id, project_id),
        )
        db.execute(
            "INSERT INTO audit_events(id, project_id, action, actor_uid) "
            "VALUES (%s, %s, 'project.created', 1000)",
            (uuid4(), project_id),
        )
    assert _revision(postgres_url) == "0002_catalog"
    result = run(upgrade_database(options))
    assert result.migration and result.migration.current == ("0012_authentication_redirects",)
    manual = run(Inventory.from_workspace("legacy").add("api", "GET", "/ready"))
    assert manual.endpoint.target_id == target_id
    with _connect(postgres_url) as db:
        assert db.execute(
            "SELECT endpoint_id FROM audit_events WHERE action = 'project.created'"
        ).fetchone() == (None,)


def test_cli_inventory_deduplicates_and_exports_clean_json(catalog_db: URL, tmp_path: Path) -> None:
    assert catalog_db.database is not None
    with _connect(catalog_db) as db:
        db.execute(
            sql.SQL("ALTER DATABASE {} SET timezone TO 'Asia/Tokyo'").format(
                sql.Identifier(catalog_db.database)
            )
        )
    runner = CliRunner()
    app = create_app()

    def cli(*arguments: str, code: int = 0) -> str:
        result = runner.invoke(app, list(arguments))
        assert result.exit_code == code, result.output
        return result.output

    cli(
        "endpoint",
        "add",
        "--target",
        "api",
        "--method",
        "get",
        "--path",
        "/v1/users/{id}",
        "--summary",
        "Manual summary",
    )
    paths = {
        "/v1/users/{id}": {"get": {"summary": "Imported summary", "tags": ["initial"]}},
        "/outside": {"post": {"operationId": "outside"}},
        "/not/../valid": {"get": {}},
    }
    filename = _write(tmp_path / "mixed.json", paths)
    output = cli("import", "openapi", str(filename), "--target", "api", code=5)
    assert "Endpoints created" in output and "Invalid endpoint path" in output
    entries = json.loads(cli("endpoint", "export", "--format", "json"))["endpoints"]
    templated = next(entry for entry in entries if entry["method"] == "GET")
    endpoint_id = templated["id"]
    assert templated["summary"] == "Manual summary"
    original_sources = {source["id"]: source for source in templated["sources"]}
    assert {source["source_type"] for source in original_sources.values()} == {"manual", "openapi"}
    assert "credential-marker" not in repr(entries) and "outside.example.test" not in repr(entries)
    cli("endpoint", "reject", endpoint_id, "--note", "Keep this review note")
    cli("import", "openapi", str(filename), "--target", "api", code=5)

    revised = _write(
        tmp_path / "revised.json",
        {
            "/v1/users/{id}": {
                "get": {"summary": "Replacement", "tags": ["revised"], "deprecated": True}
            },
        },
        version="2",
    )
    cli("import", "openapi", str(revised), "--target", "api")
    cli("import", "openapi", str(filename), "--target", "api", code=5)
    raw = cli("--quiet", "endpoint", "export", "--target", "api", "--status", "rejected")
    (exported,) = json.loads(raw)["endpoints"]
    assert exported["id"] == endpoint_id and exported["review_status"] == "rejected"
    assert exported["review_note"] == "Keep this review note"
    assert all(
        exported[key].endswith("+00:00") for key in ("created_at", "updated_at", "reviewed_at")
    )
    assert exported["metadata"]["tags"] == ["revised"] and exported["metadata"]["deprecated"]
    assert exported["summary"] == "Manual summary"
    assert len(exported["sources"]) == 3
    for source in exported["sources"]:
        assert source["first_seen_at"].endswith("+00:00")
        assert source["last_seen_at"].endswith("+00:00")
        if source["id"] in original_sources:
            previous = original_sources[source["id"]]
            assert previous["first_seen_at"] == source["first_seen_at"]
            if source["source_type"] == "openapi":
                assert previous["last_seen_at"] < source["last_seen_at"]
    assert "Keep this review note" in cli("endpoint", "show", endpoint_id)
    assert "/v1/users/{id}" in cli("endpoint", "list", "--target", "api", "--status", "rejected")
    assert json.loads(cli("endpoint", "export", "--target", "other"))["endpoints"] == []

    cli("endpoint", "approve", endpoint_id)
    cli("import", "openapi", str(revised), "--target", "api")
    (approved,) = json.loads(cli("endpoint", "export", "--status", "approved"))["endpoints"]
    assert approved["id"] == endpoint_id and approved["review_note"] is None
    cli("--project", "secondary", "endpoint", "show", endpoint_id, code=2)
    assert json.loads(cli("--project", "secondary", "endpoint", "export"))["endpoints"] == []

    outside = next(entry for entry in entries if entry["method"] == "POST")
    cli("endpoint", "approve", outside["id"], code=4)
    assert (
        json.loads(cli("endpoint", "export", "--status", "pending"))["endpoints"][0]["id"]
        == outside["id"]
    )
    with _connect(catalog_db) as db:
        actions = db.execute(
            "SELECT action, endpoint_id FROM audit_events ORDER BY created_at"
        ).fetchall()
        assert ("endpoint.approved", UUID(endpoint_id)) in actions
        assert ("endpoint.rejected", UUID(endpoint_id)) in actions
        assert ("endpoint.approved", UUID(outside["id"])) not in actions
        assert ("openapi.import_completed", None) in actions


def test_scope_denials_use_current_rules_archive_and_template_overlap(catalog_db: URL) -> None:
    from apimap.domain.scope import Category, Effect

    async def exercise() -> None:
        inventory = Inventory.from_workspace()
        catalog = Catalog.from_workspace()
        with pytest.raises(ScopeError, match="outside the target root"):
            await inventory.add("api", "GET", "/outside")
        before = await inventory.add("api", "GET", "/v1/users/{id}")
        await inventory.review(before.endpoint.id, ReviewStatus.APPROVED)
        await catalog.add_rule("api", Effect.EXCLUDE, Category.PATH, "/v1/users/internal", None)
        with pytest.raises(ScopeError, match="possible expansion"):
            await inventory.review(before.endpoint.id, ReviewStatus.APPROVED)
        assert (
            await inventory.show(before.endpoint.id)
        ).entry.endpoint.review_status == ReviewStatus.APPROVED
        with pytest.raises(ScopeError, match="possible expansion"):
            await inventory.add("api", "HEAD", "/v1/users/{id}")
        candidate = await inventory.add("api", "GET", "/v1/users/public")
        await catalog.archive_target("api")
        with pytest.raises(ScopeError, match="archived"):
            await inventory.review(candidate.endpoint.id, ReviewStatus.APPROVED)
        assert (
            await inventory.show(candidate.endpoint.id)
        ).entry.endpoint.review_status == ReviewStatus.PENDING

    run(exercise())
    with _connect(catalog_db) as db:
        assert db.execute(
            "SELECT count(*) FROM audit_events WHERE action = 'endpoint.approved'"
        ).fetchone() == (1,)


def test_invalid_document_and_database_failure_do_not_partially_commit(
    catalog_db: URL, tmp_path: Path
) -> None:
    malformed = tmp_path / "malformed.json"
    malformed.write_text('{"broken":', encoding="utf-8")
    result = run_cli("import", "openapi", str(malformed), "--target", "api")
    assert result.returncode == 2 and "Malformed OpenAPI JSON" in result.stderr
    with _connect(catalog_db) as db:
        db.execute(
            "ALTER TABLE endpoint_sources ADD CONSTRAINT forced_failure "
            "CHECK (source_location NOT LIKE '%rollback%')"
        )
    combined = _write(
        tmp_path / "combined.json", {"/v1/valid": {"get": {}}, "/v1/rollback": {"get": {}}}
    )
    with pytest.raises(DatabaseError):
        run(Inventory.from_workspace().import_openapi(combined, "api"))
    with _connect(catalog_db) as db:
        assert db.execute("SELECT count(*) FROM endpoints").fetchone() == (0,)
        assert db.execute("SELECT count(*) FROM endpoint_sources").fetchone() == (0,)
        assert db.execute(
            "SELECT count(*) FROM audit_events "
            "WHERE action IN ('endpoint.registered','openapi.import_completed')"
        ).fetchone() == (0,)


def test_uniqueness_composite_integrity_and_confirmed_catalog_deletion(catalog_db: URL) -> None:
    async def concurrent() -> UUID:
        inventory = Inventory.from_workspace()
        entries = await gather(
            inventory.add("api", "GET", "/v1/same"),
            inventory.add("api", "get", "/v1/%73ame"),
        )
        assert entries[0].endpoint.id == entries[1].endpoint.id
        return entries[0].endpoint.id

    entry_id = run(concurrent())
    with _connect(catalog_db) as db:
        rows = db.execute("SELECT id, project_id FROM targets ORDER BY name, project_id").fetchall()
        owner = db.execute(
            "SELECT target_id, project_id FROM endpoints WHERE id = %s", (entry_id,)
        ).fetchone()
        assert owner is not None
        target, project = owner
        foreign = next(row for row in rows if row[1] != project)
        with pytest.raises(errors.ForeignKeyViolation, match="fk_endpoints_target_project"):
            db.execute(
                "INSERT INTO endpoints(id, project_id, target_id, method, path) "
                "VALUES (%s,%s,%s,'GET','/v1/wrong')",
                (uuid4(), foreign[1], target),
            )
        with pytest.raises(errors.UniqueViolation, match="uq_endpoints_target_route"):
            db.execute(
                "INSERT INTO endpoints(id, project_id, target_id, method, path) "
                "VALUES (%s,%s,%s,'GET','/v1/same')",
                (uuid4(), project, target),
            )
        with pytest.raises(errors.ForeignKeyViolation, match="fk_endpoint_sources_ownership"):
            db.execute(
                "INSERT INTO endpoint_sources (id, project_id, target_id, endpoint_id, "
                "source_type, source_identifier, source_location, document_hash) "
                "VALUES (%s,%s,%s,%s,'openapi',%s,'#/paths/~1v1/get',%s)",
                (uuid4(), foreign[1], foreign[0], entry_id, "a" * 64, "b" * 64),
            )
        with pytest.raises(errors.UniqueViolation, match="uq_endpoint_sources_identity"):
            db.execute(
                "INSERT INTO endpoint_sources "
                "(id, project_id, target_id, endpoint_id, source_type, source_identifier) "
                "VALUES (%s,%s,%s,%s,'manual','manual')",
                (uuid4(), project, target, entry_id),
            )

    async def delete() -> None:
        catalog = Catalog.from_workspace()
        plan = await catalog.prepare_deletion(target="api")
        assert plan.endpoint_count == plan.source_count == 1
        with pytest.raises(InputError, match="Confirmation"):
            await catalog.delete(plan, uuid4())
        await catalog.delete(plan, plan.resource.id)

    run(delete())
    with _connect(catalog_db) as db:
        assert db.execute("SELECT count(*) FROM endpoint_sources").fetchone() == (0,)
        assert db.execute("SELECT count(*) FROM endpoints").fetchone() == (0,)
        assert db.execute("SELECT count(*) FROM targets").fetchone() == (2,)
        assert db.execute(
            "SELECT endpoint_id FROM audit_events WHERE action = 'endpoint.registered'"
        ).fetchone() == (entry_id,)


def test_archived_target_cannot_receive_imports(catalog_db: URL, tmp_path: Path) -> None:
    filename = _write(tmp_path / "archived.json", {"/v1/ping": {"get": {}}})
    run(Catalog.from_workspace().archive_target("api"))
    result = run_cli("import", "openapi", str(filename), "--target", "api")
    assert result.returncode == 2 and "archived" in result.stderr
    with _connect(catalog_db) as db:
        assert db.execute("SELECT count(*) FROM endpoints").fetchone() == (0,)
