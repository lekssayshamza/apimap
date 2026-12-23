"""Catalog workflows and PostgreSQL ownership and lifecycle constraints."""

from asyncio import gather, run
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from alembic import command
from psycopg import errors
from sqlalchemy.engine import URL, Connection
from test_cli import run_cli
from test_postgres import _connect, _revision
from test_postgres import postgres_url as postgres_url
from typer.testing import CliRunner

from apimap.application.catalog import Catalog, TargetChanges
from apimap.cli.app import create_app
from apimap.domain.catalog import Status
from apimap.domain.scope import Category, Effect
from apimap.infrastructure.database.migration import migration_config
from apimap.infrastructure.database.session import DatabaseOptions, open_database
from apimap.infrastructure.workspace import resolve_workspace
from apimap.shared.exceptions import DatabaseError, InputError

pytestmark = pytest.mark.postgres


@pytest.fixture
def upgraded(postgres_url: URL) -> URL:
    result = run_cli("db", "upgrade")
    assert result.returncode == 0, result.stderr
    return postgres_url


def test_upgrade_preserves_the_historical_baseline(postgres_url: URL) -> None:
    async def baseline() -> None:
        with migration_config() as config:

            def apply(connection: Connection) -> None:
                config.attributes["connection"] = connection
                command.upgrade(config, "0001_workspace")

            async with (
                open_database(DatabaseOptions(postgres_url, 5, 1, 0)) as database,
                database.connection() as connection,
                connection.begin(),
            ):
                await connection.run_sync(apply)

    run(baseline())
    assert _revision(postgres_url) == "0001_workspace"
    with _connect(postgres_url) as connection:
        assert connection.execute("SELECT to_regclass('public.projects')").fetchone() == (None,)
    result = run_cli("db", "upgrade")
    assert result.returncode == 0, result.stderr
    assert _revision(postgres_url) == "0012_authentication_redirects"


def test_cli_creates_projects_and_persists_workspace_selection(
    upgraded: URL,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    def cli(*args: str, input_text: str | None = None) -> str:
        result = CliRunner().invoke(create_app(), list(args), input=input_text)
        assert result.exit_code == 0, result.output
        return result.output

    paths = resolve_workspace()
    paths.config.mkdir(parents=True, mode=0o700)
    paths.config_file.write_text("# preserve comment\nAPIMAP_LOG_LEVEL=WARNING\n", encoding="utf-8")
    saved_config = paths.config_file.read_bytes()
    assert "Create a project" in cli("project", "create", "--help")
    monkeypatch.setattr(
        "apimap.cli.commands.project.sys",
        SimpleNamespace(stdin=SimpleNamespace(isatty=lambda: True)),
    )
    assert "sandbox" in cli("project", "create", input_text="Sandbox\n")
    cli("project", "create", "--name", "Payments", "--description", "Integration catalog")
    missing = CliRunner().invoke(create_app(), ["target", "list"])
    assert missing.exit_code == 2 and "Select a project" in missing.output
    cli("project", "use", "payments")
    saved_uuid = UUID(paths.current_project_file.read_text(encoding="utf-8").strip())
    assert paths.current_project_file.stat().st_mode & 0o777 == 0o600
    assert paths.config_file.read_bytes() == saved_config
    cli("target", "add", "--name", "prod", "--url", "https://API.Example.com./v1")
    cli("target", "add", "--name", "staging", "--url", "https://staging.example.com:8443/")
    cli(
        "--project",
        "sandbox",
        "target",
        "add",
        "--name",
        "prod",
        "--url",
        "http://sandbox.example.com",
    )
    assert paths.current_project_file.read_text().strip() == str(saved_uuid)
    assert "staging" in cli("target", "list", "--status", "active")
    assert "staging" not in cli("--project", "sandbox", "target", "list")
    assert "https://api.example.com/v1" in cli("target", "show", "prod")
    assert "http://sandbox.example.com/" in cli("--project", "sandbox", "target", "show", "prod")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "different-config"))
    assert "sandbox" in cli("project", "list")
    missing = CliRunner().invoke(create_app(), ["target", "list"])
    assert missing.exit_code == 2 and "Select a project" in missing.output
    with _connect(upgraded) as db:
        event = db.execute("SELECT project_id FROM audit_events WHERE action = 'project.selected'")
        assert event.fetchall() == [(saved_uuid,)]


def test_duplicate_and_cross_project_constraints(upgraded: URL) -> None:
    async def create() -> tuple[UUID, UUID, UUID]:
        catalog = Catalog.from_workspace()
        first = await catalog.create_project("Shared Name", "first")
        second = await catalog.create_project("Shared Name", "second")
        with pytest.raises(InputError, match="slug already in use"):
            await catalog.create_project("Another", "first")
        one = Catalog.from_workspace("first")
        two = Catalog.from_workspace("second")
        target = await one.create_target("api", "https://api.example.com", None, False)
        await two.create_target("api", "https://api.example.org", None, False)
        with pytest.raises(InputError, match="already exists"):
            await one.create_target("api", "https://backup.example.com", None, False)
        with pytest.raises(InputError, match="Target not found in this project"):
            await two.target_scope(str(target.id))
        await one.add_rule("api", Effect.EXCLUDE, Category.PATH, "/admin/", None)
        with pytest.raises(InputError, match="already exists"):
            await one.add_rule("api", Effect.EXCLUDE, Category.PATH, "/%61dmin", None)
        return first.id, second.id, target.id

    first, second, target = run(create())
    with _connect(upgraded) as db:
        with pytest.raises(errors.ForeignKeyViolation, match="fk_scope_rules_target_project"):
            db.execute(
                "INSERT INTO target_scope_rules "
                "(id, project_id, target_id, effect, category, pattern) "
                "VALUES (%s, %s, %s, 'allow', 'path', '/v2')",
                (uuid4(), second, target),
            )
        with pytest.raises(errors.RestrictViolation, match="fk_targets_project"):
            db.execute("DELETE FROM projects WHERE id = %s", (first,))
        assert db.execute("SELECT count(*) FROM target_scope_rules").fetchone() == (1,)
        assert db.execute(
            "SELECT count(*) FROM audit_events WHERE action = 'scope.added'"
        ).fetchone() == (1,)


def test_scope_and_edit_cli_validate_and_confirm_changes(
    upgraded: URL, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = CliRunner()
    app = create_app()
    monkeypatch.setattr(
        "apimap.cli.commands.target.sys",
        SimpleNamespace(stdin=SimpleNamespace(isatty=lambda: False)),
    )
    assert runner.invoke(app, ["project", "create", "--name", "Lab"]).exit_code == 0
    assert runner.invoke(app, ["project", "use", "lab"]).exit_code == 0
    for url in ("ftp://api.example.com", "https://user:sensitive-value@api.example.com/"):
        invalid = runner.invoke(app, ["target", "add", "--url", url])
        assert invalid.exit_code == 2
        assert "sensitive-value" not in invalid.output
    assert (
        runner.invoke(
            app, ["target", "add", "--name", "api", "--url", "https://api.example.com"]
        ).exit_code
        == 0
    )
    scope_args = ["target", "scope"]
    assert (
        runner.invoke(
            app, [*scope_args, "add", "api", "--allow-host", "staging.api.example.com"]
        ).exit_code
        == 0
    )
    assert (
        runner.invoke(app, [*scope_args, "add", "api", "--exclude-path", "/admin/"]).exit_code == 0
    )
    rules = run(Catalog.from_workspace().target_scope("api")).rules
    exclusion = next(rule for rule in rules if rule.effect == Effect.EXCLUDE)
    preview = runner.invoke(
        app,
        [
            *scope_args,
            "preview",
            "api",
            "--url",
            "https://staging.api.example.com/admin",
            "--url",
            "https://api.example.com/administrator?token=sensitive-value",
        ],
    )
    assert preview.exit_code == 4 and "path_exclusion" in preview.output
    assert str(exclusion.id) in preview.output
    assert "Allowed" in preview.output and "sensitive-value" not in preview.output
    assert runner.invoke(app, [*scope_args, "disable", "api", str(exclusion.id)]).exit_code == 0
    allowed = runner.invoke(
        app, [*scope_args, "preview", "api", "--url", "https://staging.api.example.com/admin"]
    )
    assert allowed.exit_code == 0 and "host_rule" in allowed.output
    assert runner.invoke(app, [*scope_args, "enable", "api", str(exclusion.id)]).exit_code == 0
    assert runner.invoke(app, [*scope_args, "remove", "api", str(exclusion.id)]).exit_code == 0

    proposed = runner.invoke(
        app,
        ["target", "edit", "api", "--include-subdomains", "--url", "https://api.example.com/v2"],
    )
    assert (
        proposed.exit_code == 2
        and "Proposed changes" in proposed.output
        and "--yes" in proposed.output
    )
    unchanged = run(Catalog.from_workspace().target_scope("api")).target
    assert unchanged.root.path == "/" and not unchanged.include_subdomains
    edited = runner.invoke(
        app,
        [
            "target",
            "edit",
            "api",
            "--include-subdomains",
            "--url",
            "https://api.example.com/v2",
            "--yes",
        ],
    )
    assert edited.exit_code == 0, edited.output
    snapshot = run(Catalog.from_workspace().target_scope("api"))
    assert snapshot.target.root.path == "/v2" and snapshot.target.include_subdomains
    assert (
        runner.invoke(app, ["target", "edit", "api", "--no-include-subdomains", "--yes"]).exit_code
        == 0
    )
    assert runner.invoke(app, [*scope_args, "show", "api"]).exit_code == 0
    with _connect(upgraded) as db:
        assert {
            "target.edited",
            "target.root_changed",
            "target.subdomains_enabled",
            "target.subdomains_disabled",
            "scope.enabled",
            "scope.disabled",
            "scope.removed",
        } <= {row[0] for row in db.execute("SELECT action FROM audit_events")}


def test_archive_and_permanent_deletion_keep_other_projects_intact(upgraded: URL) -> None:
    async def setup() -> tuple[UUID, UUID, UUID]:
        catalog = Catalog.from_workspace()
        main = await catalog.create_project("Main")
        other = await catalog.create_project("Other")
        await catalog.use_project("main")
        target = await catalog.create_target("api", "https://api.example.com", None, False)
        await catalog.add_rule("api", Effect.EXCLUDE, Category.PATH, "/admin", None)
        await catalog.create_target("retained", "https://another.example.com", None, False)
        await Catalog.from_workspace("other").create_target(
            "api", "https://other.example.com", None, False
        )
        await catalog.archive_target("retained")
        archived = await catalog.archive_project("main")
        assert archived.status == Status.ARCHIVED and archived.archived_at is not None
        with pytest.raises(InputError, match="saved project is archived"):
            await catalog.create_target("new", "https://new.example.com", None, False)
        with pytest.raises(InputError, match="project is archived"):
            await catalog.use_project("main")
        stored = await Catalog.from_workspace("main").target_scope("api")
        assert len(stored.rules) == 1
        decision = (
            await Catalog.from_workspace("main").preview_scope("api", ["https://api.example.com"])
        )[0]
        assert not decision.allowed
        return main.id, other.id, target.id

    main, other, target = run(setup())
    runner = CliRunner()
    app = create_app()
    archived = runner.invoke(app, ["--project", "main", "target", "list", "--status", "archived"])
    assert archived.exit_code == 0 and "retained" in archived.output
    invalid = runner.invoke(
        app, ["--project", "main", "target", "delete", "api", "--confirm", str(other)]
    )
    assert invalid.exit_code == 2 and "Nothing was deleted" in invalid.output
    result = runner.invoke(
        app, ["--project", "main", "target", "delete", "api", "--confirm", str(target)]
    )
    assert result.exit_code == 0 and "Scope rules to delete" in result.output
    assert runner.invoke(app, ["project", "delete", "main", "--confirm", str(other)]).exit_code == 2
    assert runner.invoke(app, ["project", "delete", "main", "--confirm", str(main)]).exit_code == 0
    assert "no longer exists" in runner.invoke(app, ["target", "list"]).output
    with _connect(upgraded) as db:
        assert db.execute("SELECT id FROM projects").fetchall() == [(other,)]
        assert db.execute("SELECT project_id FROM targets").fetchall() == [(other,)]
        assert db.execute("SELECT count(*) FROM target_scope_rules").fetchone() == (0,)
        assert db.execute(
            "SELECT count(*) FROM audit_events WHERE project_id = %s "
            "AND action IN ('project.deleted', 'target.deleted')",
            (main,),
        ).fetchone() == (2,)


def test_reviewed_changes_are_revalidated_and_concurrent_collisions_are_atomic(
    upgraded: URL,
) -> None:
    async def exercise() -> None:
        catalog = Catalog.from_workspace("main")
        project = await catalog.create_project("Main")
        await catalog.create_target("api", "https://api.example.com", None, False)
        edit = await catalog.plan_edit("api", TargetChanges(include_subdomains=True))
        deletion = await catalog.prepare_deletion(project="main")
        await catalog.add_rule("api", Effect.EXCLUDE, Category.PATH, "/admin", None)
        with pytest.raises(InputError, match="changed while you were reviewing"):
            await catalog.edit_target(edit, confirm_scope=True)
        with pytest.raises(InputError, match="dependent counts changed"):
            await catalog.delete(deletion, project.id)
        with pytest.raises(InputError, match="identity"):
            await catalog.edit_target(
                replace(edit, after=replace(edit.after, id=uuid4())), confirm_scope=True
            )
        results = await gather(
            catalog.create_target("collision", "https://a.example.com", None, False),
            catalog.create_target("collision", "https://b.example.com", None, False),
            return_exceptions=True,
        )
        assert sum(isinstance(result, InputError) for result in results) == 1
        assert len((await catalog.targets())[1]) == 2

    run(exercise())
    with _connect(upgraded) as db:
        assert db.execute(
            "SELECT count(*) FROM audit_events WHERE action = 'target.created'"
        ).fetchone() == (2,)
        assert db.execute(
            "SELECT count(*) FROM audit_events WHERE action LIKE '%deleted'"
        ).fetchone() == (0,)


def test_selection_restores_prior_file_on_database_rollback(upgraded: URL) -> None:
    catalog = Catalog.from_workspace()
    first = run(catalog.create_project("First"))
    run(catalog.create_project("Second"))
    run(catalog.use_project("first"))
    selection_file = resolve_workspace().current_project_file
    with _connect(upgraded) as db:
        db.execute(
            "ALTER TABLE audit_events ADD CONSTRAINT test_no_new_selections "
            "CHECK (action != 'project.selected') NOT VALID"
        )
    with pytest.raises(DatabaseError):
        run(catalog.use_project("second"))
    assert selection_file.read_text(encoding="utf-8").strip() == str(first.id)
    with _connect(upgraded) as db:
        assert db.execute(
            "SELECT project_id FROM audit_events WHERE action = 'project.selected'"
        ).fetchall() == [(first.id,)]
