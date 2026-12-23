"""Integration tests against databases created on a dedicated local test server."""

import os
import stat
from asyncio import run
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import psycopg
import pytest
from psycopg import sql
from sqlalchemy import text
from sqlalchemy.engine import URL
from test_cli import run_cli
from typer.testing import CliRunner

from apimap.cli.app import create_app
from apimap.infrastructure.database.migration import inspect_database, upgrade_database
from apimap.infrastructure.database.session import DatabaseOptions, open_database
from apimap.infrastructure.database.url import parse_database_url
from apimap.infrastructure.workspace import resolve_workspace

pytestmark = pytest.mark.postgres


def _connect(url: URL) -> psycopg.Connection[tuple[object, ...]]:
    return psycopg.connect(
        **url.translate_connect_args(username="user", database="dbname"),
        sslmode="disable",
        connect_timeout=5,
        autocommit=True,
    )


@pytest.fixture
def postgres_url(monkeypatch: pytest.MonkeyPatch) -> Iterator[URL]:
    raw = os.environ.get("TEST_APIMAP_POSTGRES_URL")
    if raw is None:
        pytest.skip("Set TEST_APIMAP_POSTGRES_URL to a dedicated local PostgreSQL test server")
    admin_url = parse_database_url(raw)
    if (
        admin_url.host not in {"127.0.0.1", "localhost", "::1"}
        or admin_url.database != "apimap_test"
    ):
        pytest.fail("The dedicated test server must be on loopback with an apimap_test database")
    name = f"apimap_it_{uuid4().hex}"
    with _connect(admin_url) as admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
        url = admin_url.set(database=name)
        monkeypatch.setenv("APIMAP_DB_URL", url.render_as_string(hide_password=False))
        try:
            yield url
        finally:
            admin.execute(sql.SQL("DROP DATABASE {}").format(sql.Identifier(name)))


def _revision(url: URL) -> str | None:
    with _connect(url) as connection:
        row = connection.execute("SELECT to_regclass('public.alembic_version')").fetchone()
        if row is None or row[0] is None:
            return None
        row = connection.execute("SELECT version_num FROM alembic_version").fetchone()
        return str(row[0]) if row is not None else None


def test_async_sessions_commit_and_rollback_and_release_connections(postgres_url: URL) -> None:
    options = DatabaseOptions(postgres_url, 5, 1, 0)

    async def exercise() -> None:
        async with open_database(options) as database:
            async with database.session() as session, session.begin():
                await session.execute(text("CREATE TABLE session_test (value INTEGER)"))
                await session.execute(text("INSERT INTO session_test VALUES (17)"))
            async with database.session() as session:
                await session.execute(text("INSERT INTO session_test VALUES (28)"))
            async with database.session() as session:
                result = await session.execute(text("SELECT value FROM session_test"))
                assert result.scalars().all() == [17]

    run(exercise())
    with _connect(postgres_url) as connection:
        open_clients = connection.execute(
            "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()"
        ).fetchone()
    assert open_clients == (1,)


def test_head_and_repeat_upgrade(postgres_url: URL) -> None:
    options = DatabaseOptions(postgres_url, 5, 1, 0)
    initial = run(inspect_database(options))
    assert initial.migration is not None and initial.migration.pending
    assert initial.migration.current == ()
    result = run(upgrade_database(options))
    assert result.migration is not None and not result.migration.pending
    assert result.migration.current == ("0012_authentication_redirects",)
    assert run(upgrade_database(options)) == result
    with _connect(postgres_url) as connection:
        tables = connection.execute("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")
        assert {row[0] for row in tables} == {
            "alembic_version",
            "projects",
            "targets",
            "target_scope_rules",
            "audit_events",
            "endpoints",
            "endpoint_sources",
            "discovery_runs",
            "discovery_candidates",
            "auth_profiles",
            "encrypted_credentials",
            "assessment_profiles",
            "scans",
            "scan_tasks",
            "check_executions",
            "scan_executions",
        }


def test_external_cli_init_and_doctor_are_safe(postgres_url: URL, tmp_path: Path) -> None:
    paths = resolve_workspace()
    paths.config.mkdir(parents=True, mode=0o700)
    original = "# my note\nAPIMAP_LOG_LEVEL=WARNING\n"
    paths.config_file.write_text(original)
    paths.config_file.chmod(0o600)
    snapshot = {path: path.stat().st_mtime_ns for path in tmp_path.rglob("*")}
    check = run_cli("doctor")
    assert check.returncode == 0, check.stderr
    assert "external" in check.stdout and "Connected to PostgreSQL" in check.stdout
    assert "pending migrations" in check.stdout
    assert _revision(postgres_url) is None
    assert {path: path.stat().st_mtime_ns for path in tmp_path.rglob("*")} == snapshot

    initialized = run_cli("init", "--mode", "external", "--non-interactive")
    assert initialized.returncode == 0, initialized.stderr
    assert _revision(postgres_url) is None
    assert paths.config_file.read_text() == original + "APIMAP_DB_MODE=external\n"
    for path in (paths.config, paths.data, paths.cache, paths.state):
        assert stat.S_IMODE(path.stat().st_mode) == 0o700
    assert stat.S_IMODE(paths.config_file.stat().st_mode) == 0o600
    assert not paths.managed_file.exists()

    config = paths.config_file.stat()
    initialized = run_cli("init", "--non-interactive", "--yes")
    assert initialized.returncode == 0, initialized.stderr
    assert paths.config_file.stat().st_ino == config.st_ino
    assert _revision(postgres_url) == "0012_authentication_redirects"
    status = run_cli("db", "status")
    assert status.returncode == 0, status.stderr
    assert "0012_authentication_redirects" in status.stdout
    result = run_cli("db", "upgrade")
    assert result.returncode == 0, result.stderr
    assert "0012_authentication_redirects" in result.stdout


def test_unknown_revision_preserves_connectivity_and_refuses_upgrade(postgres_url: URL) -> None:
    assert run_cli("db", "upgrade").returncode == 0
    with _connect(postgres_url) as connection:
        connection.execute("UPDATE alembic_version SET version_num = 'private-unknown-revision'")
    for args in [("doctor",), ("db", "status")]:
        command = run_cli(*args)
        assert command.returncode == 3
        assert "Connected" in command.stderr and "migration history is unknown" in command.stderr
        assert "private-unknown-revision" not in command.stderr
    assert run_cli("db", "upgrade").returncode == 3
    assert _revision(postgres_url) == "private-unknown-revision"


def test_external_authentication_error_hides_credentials(
    postgres_url: URL, monkeypatch: pytest.MonkeyPatch
) -> None:
    marker = f"private-test-value-{uuid4().hex}"
    invalid_url = postgres_url.set(password=marker)
    monkeypatch.setenv("APIMAP_DB_URL", invalid_url.render_as_string(hide_password=False))
    for args in [("db", "status"), ("doctor",)]:
        command = run_cli("--verbose", *args)
        assert command.returncode == 3
        assert "authentication failed" in command.stderr
        assert marker not in command.stdout + command.stderr
        assert "postgresql+psycopg://" not in command.stdout + command.stderr


def test_interactive_init_hides_url_and_requires_migration_confirmation(
    postgres_url: URL, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("APIMAP_DB_URL")
    monkeypatch.setattr(
        "apimap.cli.commands.initialize.sys",
        SimpleNamespace(stdin=SimpleNamespace(isatty=lambda: True)),
    )
    url = postgres_url.render_as_string(hide_password=False)
    result = CliRunner().invoke(create_app(), ["init"], input=f"n\n{url}\nn\n")
    assert result.exit_code == 0, result.stderr
    assert "Apply pending database migrations?" in result.output
    assert url not in result.output
    assert _revision(postgres_url) is None
    config = resolve_workspace().config_file
    assert stat.S_IMODE(config.stat().st_mode) == 0o600
    assert url in config.read_text()
    applied = run_cli("init", "--non-interactive", "--yes")
    assert applied.returncode == 0, applied.stderr
    assert _revision(postgres_url) == "0012_authentication_redirects"
