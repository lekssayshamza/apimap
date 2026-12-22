"""Interactive and unattended workspace initialization."""

import sys
from typing import Annotated

import typer
from pydantic import SecretStr

from apimap.application.database import apply_migrations
from apimap.application.initialize import initialization_settings, initialize
from apimap.cli.commands.database import render_status
from apimap.cli.output import OutputOptions
from apimap.infrastructure.configuration import DatabaseMode
from apimap.shared.exceptions import ConfigurationError, DatabaseError, ExitCode


def initialize_command(
    context: typer.Context,
    mode: Annotated[
        DatabaseMode | None, typer.Option(help="Choose managed or external PostgreSQL.")
    ] = None,
    port: Annotated[
        int | None, typer.Option(help="Local TCP port for a new managed deployment.")
    ] = None,
    non_interactive: Annotated[
        bool, typer.Option(help="Use explicit settings and skip prompts.")
    ] = False,
    yes: Annotated[
        bool, typer.Option("--yes", help="Confirm applying pending database migrations.")
    ] = False,
) -> None:
    """Prepare a private workspace, verify PostgreSQL, and optionally apply migrations."""
    options = context.find_object(OutputOptions) or OutputOptions()
    try:
        interactive = not non_interactive and sys.stdin.isatty()
        settings = initialization_settings(mode)
        selected = mode or settings.database_mode
        if selected is None:
            if not interactive:
                raise ConfigurationError(
                    "Choose --mode managed or --mode external for unattended initialization."
                )
            managed = typer.confirm("Use local Docker Compose to manage PostgreSQL?", default=True)
            selected = DatabaseMode.MANAGED if managed else DatabaseMode.EXTERNAL

        entered_url = None
        if selected == DatabaseMode.EXTERNAL and settings.db_url is None:
            if not interactive:
                raise ConfigurationError(
                    "Set APIMAP_DB_URL in the environment or a private configuration file."
                )
            entered_url = SecretStr(
                typer.prompt("PostgreSQL connection URL (saved locally)", hide_input=True)
            )

        result = initialize(selected, entered_url=entered_url, port=port)
        status = result.status
        if status.migration is None:
            raise DatabaseError(
                status.migration_error or "Could not inspect the database migration state."
            )
        if status.migration.pending and (
            yes
            or (interactive and typer.confirm("Apply pending database migrations?", default=False))
        ):
            status = apply_migrations(result.target)

        if not options.quiet:
            console = options.console()
            console.print(f"Workspace configuration: {result.workspace.config}")
            console.print(f"Workspace data: {result.workspace.data}")
            console.print(f"Workspace cache: {result.workspace.cache}")
            console.print(f"Workspace state: {result.workspace.state}")
        render_status(options, selected, status)
        if not options.quiet and status.migration is not None and status.migration.pending:
            options.console().print(
                "Run apimap db upgrade when ready to apply the pending migrations."
            )
    except typer.Abort:
        raise typer.Exit(ExitCode.CANCELLED) from None
    except Exception as error:
        raise options.fail(error) from None
