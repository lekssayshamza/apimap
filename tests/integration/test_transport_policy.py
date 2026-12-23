"""Upgrade the Milestone 3 schema and load live policy from the selected project."""

from asyncio import run
from uuid import uuid4

import pytest
from alembic import command
from sqlalchemy import Connection
from sqlalchemy.engine import URL
from test_postgres import _connect, _revision
from test_postgres import postgres_url as postgres_url
from typer.testing import CliRunner

from apimap.application.catalog import Catalog, TargetChanges
from apimap.cli.app import create_app
from apimap.domain.catalog import Status, TargetContext
from apimap.infrastructure.database.migration import migration_config, upgrade_database
from apimap.infrastructure.database.session import DatabaseOptions, open_database
from apimap.shared.exceptions import InputError

pytestmark = pytest.mark.postgres


def test_upgrade_and_edit_network_policy(postgres_url: URL) -> None:
    options = DatabaseOptions(postgres_url, 5, 1, 0)

    async def migration_three() -> None:
        with migration_config() as config:

            def apply(connection: Connection) -> None:
                config.attributes["connection"] = connection
                command.upgrade(config, "0003_inventory")

            async with (
                open_database(options) as database,
                database.connection() as connection,
                connection.begin(),
            ):
                await connection.run_sync(apply)

    run(migration_three())
    first, second, target_id = uuid4(), uuid4(), uuid4()
    with _connect(postgres_url) as db:
        db.execute(
            "INSERT INTO projects (id, slug, name) VALUES (%s, 'lab', 'Lab'), "
            "(%s, 'other', 'Other')",
            (first, second),
        )
        db.execute(
            "INSERT INTO targets (id, project_id, name, root_url, root_hostname) "
            "VALUES (%s, %s, 'loop', 'http://127.0.0.1:8080/', '127.0.0.1')",
            (target_id, first),
        )
    assert _revision(postgres_url) == "0003_inventory"
    run(upgrade_database(options))
    assert _revision(postgres_url) == "0012_authentication_redirects"
    with _connect(postgres_url) as db:
        assert db.execute(
            "SELECT allow_private_networks, allow_loopback FROM targets WHERE id = %s",
            (target_id,),
        ).fetchone() == (False, False)

    context = TargetContext(first, target_id)
    catalog = Catalog.from_workspace("lab")
    original = run(catalog.transport_scope(context)).target
    assert not original.allow_private_networks and not original.allow_loopback

    runner = CliRunner()
    app = create_app()
    args = ["--project", "lab", "target"]
    unconfirmed = runner.invoke(app, [*args, "edit", "loop", "--allow-private-networks"])
    assert unconfirmed.exit_code == 2 and "Allow private networks" in unconfirmed.output
    assert not run(catalog.transport_scope(context)).target.allow_private_networks

    edited = runner.invoke(
        app, [*args, "edit", "loop", "--allow-private-networks", "--allow-loopback", "--yes"]
    )
    assert edited.exit_code == 0, edited.output
    enabled = run(catalog.transport_scope(context)).target
    assert enabled.allow_private_networks and enabled.allow_loopback
    show = runner.invoke(app, [*args, "show", "loop"])
    assert show.exit_code == 0
    assert "Allow private networks" in show.output and "Allow loopback" in show.output

    wrong_project = runner.invoke(
        app,
        ["--project", "other", "target", "edit", str(target_id), "--no-allow-loopback", "--yes"],
    )
    assert wrong_project.exit_code == 2
    with pytest.raises(InputError, match="Target not found"):
        run(Catalog.from_workspace("other").transport_scope(context))
    with pytest.raises(InputError, match="does not belong"):
        run(catalog.transport_scope(TargetContext(second, target_id)))
    planned = run(catalog.plan_edit("loop", TargetChanges(allow_loopback=False)))
    with pytest.raises(InputError, match="different project"):
        run(Catalog.from_workspace("other").edit_target(planned, confirm_scope=True))

    disabled = runner.invoke(
        app, [*args, "edit", "loop", "--no-allow-private-networks", "--no-allow-loopback", "--yes"]
    )
    assert disabled.exit_code == 0, disabled.output
    assert run(catalog.archive_target("loop")).status is Status.ARCHIVED
    rejected = runner.invoke(app, [*args, "edit", "loop", "--allow-loopback", "--yes"])
    assert rejected.exit_code == 2 and "archived" in rejected.output

    with _connect(postgres_url) as db:
        assert db.execute("SELECT count(*) FROM endpoints").fetchone() == (0,)
        assert db.execute(
            "SELECT allow_private_networks, allow_loopback FROM targets WHERE id = %s",
            (target_id,),
        ).fetchone() == (False, False)
        assert db.execute(
            "SELECT action FROM audit_events WHERE project_id = %s AND target_id = %s "
            "AND action NOT IN ('target.edited', 'target.archived') ORDER BY action",
            (first, target_id),
        ).fetchall() == [
            ("target.loopback_disabled",),
            ("target.loopback_enabled",),
            ("target.private_networks_disabled",),
            ("target.private_networks_enabled",),
        ]
