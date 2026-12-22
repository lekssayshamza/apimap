"""Database command registration and terminal status presentation."""

from collections.abc import Callable

import typer
from rich.table import Table

from apimap.application import database
from apimap.cli.output import OutputOptions
from apimap.infrastructure.configuration import DatabaseMode
from apimap.infrastructure.database.migration import DatabaseStatus
from apimap.shared.exceptions import DatabaseError


def render_status(options: OutputOptions, mode: DatabaseMode, status: DatabaseStatus) -> None:
    migration = status.migration
    if not options.quiet or migration is None:
        table = Table(title="APIMAP PostgreSQL", title_style="bold cyan", header_style="bold")
        table.add_column("Check")
        table.add_column("Result")
        table.add_row("Mode", mode)
        table.add_row("Connectivity", "Connected")
        table.add_row("PostgreSQL version", status.version)
        if migration is None:
            table.add_row("Migrations", status.migration_error or "Unavailable.")
        else:
            table.add_row("Current revision", ", ".join(migration.current) or "None")
            table.add_row("Expected revision", ", ".join(migration.heads) or "None")
            table.add_row("Pending migrations", "Yes" if migration.pending else "No")
        options.console(stderr=migration is None).print(table)


def _show_result(
    context: typer.Context, operation: Callable[[], tuple[DatabaseMode, DatabaseStatus]]
) -> None:
    options = context.find_object(OutputOptions) or OutputOptions()
    try:
        mode, result = operation()
        render_status(options, mode, result)
        if result.migration is None:
            raise DatabaseError("Could not inspect the database migration state.")
    except Exception as error:
        raise options.fail(error) from None


def create_database_cli() -> typer.Typer:
    app = typer.Typer(no_args_is_help=True, rich_markup_mode=None)

    @app.command()
    def status(context: typer.Context) -> None:
        """Show the database mode, connectivity, server version and migration state."""
        _show_result(context, database.database_status)

    @app.command()
    def start(context: typer.Context) -> None:
        """Start managed PostgreSQL and wait for its health check."""
        _show_result(context, database.start_database)

    @app.command()
    def stop(context: typer.Context) -> None:
        """Stop managed PostgreSQL and preserve its volume."""
        options = context.find_object(OutputOptions) or OutputOptions()
        try:
            database.stop_database()
            if not options.quiet:
                options.console().print("Managed PostgreSQL stopped. Its volume is preserved.")
        except Exception as error:
            raise options.fail(error) from None

    @app.command()
    def upgrade(context: typer.Context) -> None:
        """Apply pending migrations to the configured PostgreSQL database."""
        _show_result(context, database.upgrade)

    return app
