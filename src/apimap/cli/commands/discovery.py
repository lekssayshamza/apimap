"""Discovery commands use existing project selection and error presentation."""

import json
import sys
from asyncio import run as async_run
from typing import Annotated, Literal
from uuid import UUID

import typer

from apimap.application.discovery import Discovery
from apimap.cli.commands.catalog_common import show_table, workspace_command
from apimap.domain.discovery import DiscoveryLimits, DiscoveryMethod
from apimap.shared.exceptions import ExitCode, InputError


def create_discovery_cli() -> typer.Typer:
    app = typer.Typer(no_args_is_help=True, rich_markup_mode=None)

    @app.command()
    def run(
        context: typer.Context,
        target: Annotated[str, typer.Option(help="Target name or UUID in the selected project.")],
        method: Annotated[
            list[DiscoveryMethod] | None, typer.Option(help="Repeat to select inspection methods.")
        ] = None,
        max_resources: Annotated[int, typer.Option(min=1, max=50)] = 15,
        max_candidates: Annotated[int, typer.Option(min=1, max=2000)] = 500,
        max_assets: Annotated[int, typer.Option(min=0, max=20)] = 5,
        format: Annotated[Literal["table", "json"], typer.Option()] = "table",
        confirm_authorized: Annotated[
            bool, typer.Option(help="Confirm authorization for bounded GET resource inspection.")
        ] = False,
    ) -> None:
        """Inspect the root, robots, sitemaps, and root-referenced JavaScript with bounded GETs.

        In-scope subdomains require target opt-in. Their candidates retain their hostnames.
        Only root-host routes qualify for endpoint inventory promotion.
        """
        with workspace_command(context, Discovery) as (service, options):
            if not confirm_authorized and not sys.stdin.isatty():
                raise InputError("Pass --confirm-authorized for non-interactive discovery.")
            if not confirm_authorized and not typer.confirm(
                "Confirm authorization for bounded GET resource inspection?", default=False
            ):
                raise InputError(
                    "Authorization confirmation is required. Use --confirm-authorized."
                )
            result = async_run(
                service.execute(
                    target,
                    tuple(method or DiscoveryMethod),
                    DiscoveryLimits(
                        max_resources=max_resources,
                        max_candidates=max_candidates,
                        max_assets=max_assets,
                    ),
                )
            )
            if format == "json":
                typer.echo(json.dumps(result))
            else:
                show_table(
                    options,
                    "Discovery run",
                    ("Field", "Value"),
                    ((key, str(value)) for key, value in result.items()),
                )
            if result["status"] != "COMPLETED":
                raise typer.Exit(
                    ExitCode.PARTIAL if result["status"] == "PARTIAL" else ExitCode.ERROR
                )

    @app.command("list")
    def list_runs(context: typer.Context) -> None:
        """List recent discovery runs in the selected project."""
        with workspace_command(context, Discovery) as (service, options):
            rows = async_run(service.list_runs())
            show_table(
                options,
                "Discovery runs",
                ("UUID", "Target", "Status", "Started"),
                (
                    (
                        str(row["id"]),
                        str(row["target_id"]),
                        str(row["status"]),
                        str(row["started_at"]),
                    )
                    for row in rows
                ),
            )

    @app.command()
    def show(context: typer.Context, run_id: UUID) -> None:
        """Show a discovery run, resource counts, and method outcomes."""
        with workspace_command(context, Discovery) as (service, _):
            typer.echo(json.dumps(async_run(service.show_run(run_id))))

    @app.command()
    def candidates(context: typer.Context, run_id: UUID) -> None:
        """List candidate references from a discovery run as JSON."""
        with workspace_command(context, Discovery) as (service, _):
            typer.echo(json.dumps(async_run(service.list_candidates(run_id))))

    @app.command()
    def candidate(context: typer.Context, candidate_id: UUID) -> None:
        """Show one candidate and its discovery sources as JSON."""
        with workspace_command(context, Discovery) as (service, _):
            typer.echo(json.dumps(async_run(service.show_candidate(candidate_id))))

    return app
