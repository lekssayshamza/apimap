"""CLI for persistent project management."""

import sys
from asyncio import run
from typing import Annotated

import typer

from apimap.cli.commands.catalog_common import (
    catalog_command,
    confirm_deletion,
    message,
    show_table,
    timestamp,
)
from apimap.domain.catalog import Status
from apimap.shared.exceptions import InputError


def create_project_cli() -> typer.Typer:
    app = typer.Typer(no_args_is_help=True, rich_markup_mode=None)

    @app.command()
    def create(
        context: typer.Context,
        name: Annotated[str | None, typer.Option(help="Project display name.")] = None,
        slug: Annotated[str | None, typer.Option(help="Stable identifier for the project.")] = None,
        description: Annotated[
            str | None, typer.Option(help="Optional project description.")
        ] = None,
    ) -> None:
        """Create a project with a unique slug."""
        with catalog_command(context) as (catalog, options):
            if name is None:
                if not sys.stdin.isatty():
                    raise InputError("Supply --name when creating a project non-interactively.")
                name = typer.prompt("Project name")
            project = run(catalog.create_project(name, slug, description))
            message(options, f"Created project {project.slug} ({project.id}).")

    @app.command("list")
    def list_projects(
        context: typer.Context,
        status: Annotated[Status | None, typer.Option(help="Filter by active or archived.")] = None,
    ) -> None:
        """List projects and their lifecycle status."""
        with catalog_command(context) as (catalog, options):
            rows = run(catalog.projects(status))
            show_table(
                options,
                "Projects",
                ("Slug", "Name", "Status", "UUID", "Updated"),
                (
                    (row.slug, row.name, row.status, str(row.id), timestamp(row.updated_at))
                    for row in rows
                ),
            )

    @app.command()
    def show(context: typer.Context, project: str) -> None:
        """Show a project by slug or UUID."""
        with catalog_command(context) as (catalog, options):
            item = run(catalog.project(project))
            show_table(
                options,
                "Project",
                ("Field", "Value"),
                [
                    ("Name", item.name),
                    ("Slug", item.slug),
                    ("UUID", str(item.id)),
                    ("Description", item.description or ""),
                    ("Status", item.status),
                    ("Created", timestamp(item.created_at)),
                    ("Updated", timestamp(item.updated_at)),
                    ("Archived", timestamp(item.archived_at)),
                ],
            )

    @app.command()
    def use(context: typer.Context, project: str) -> None:
        """Save an active project as the current workspace project."""
        with catalog_command(context) as (catalog, options):
            item = run(catalog.use_project(project))
            message(options, f"Current project is {item.slug} ({item.id}).")

    @app.command()
    def archive(context: typer.Context, project: str) -> None:
        """Archive a project and preserve its targets and rules."""
        with catalog_command(context) as (catalog, options):
            item = run(catalog.archive_project(project))
            message(
                options, f"Project {item.slug} is archived. Its targets and rules are preserved."
            )

    @app.command()
    def delete(
        context: typer.Context,
        project: str,
        confirm: Annotated[
            str | None, typer.Option(help="Confirm with this project's exact UUID.")
        ] = None,
    ) -> None:
        """Permanently delete a project and its dependent catalog records."""
        with catalog_command(context) as (catalog, options):
            plan = run(catalog.prepare_deletion(project=project))
            resource_id = confirm_deletion(options, plan, confirm)
            run(catalog.delete(plan, resource_id))
            message(options, f"Deleted project {plan.project.slug} ({resource_id}).")

    return app
