"""Presentation helpers for project and target commands."""

import json
import sys
from collections.abc import Iterable, Iterator
from contextlib import AbstractContextManager, contextmanager
from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

import typer
from rich.table import Table
from rich.text import Text

from apimap.application.catalog import Catalog, CatalogSelection, Deletion
from apimap.cli.output import OutputOptions
from apimap.domain.catalog import identifier_uuid
from apimap.shared.exceptions import ExitCode, InputError

OutputFormat = Annotated[Literal["table", "json"], typer.Option(help="Output format.")]


def show_json(**fields: object) -> None:
    typer.echo(json.dumps({"schema_version": 1, **fields}, sort_keys=True))


@contextmanager
def workspace_command[Service: CatalogSelection](
    context: typer.Context, service: type[Service]
) -> Iterator[tuple[Service, OutputOptions]]:
    options = context.find_object(OutputOptions) or OutputOptions()
    project = context.meta.get("project")
    try:
        yield service.from_workspace(project if isinstance(project, str) else None), options
    except typer.Exit:
        raise
    except typer.Abort:
        raise typer.Exit(ExitCode.CANCELLED) from None
    except Exception as error:
        raise options.fail(error) from None


def catalog_command(
    context: typer.Context,
) -> AbstractContextManager[tuple[Catalog, OutputOptions]]:
    return workspace_command(context, Catalog)


def show_table(
    options: OutputOptions,
    title: str,
    columns: tuple[str, ...],
    rows: Iterable[tuple[str | Text, ...]],
    *,
    always: bool = False,
) -> None:
    if options.quiet and not always:
        return
    table = Table(title=title, title_style="bold cyan", header_style="bold")
    for column in columns:
        if column in {"UUID", "Rule UUID"}:
            table.add_column(column, min_width=36, no_wrap=True)
        else:
            table.add_column(column, overflow="fold")
    for row in rows:
        table.add_row(*row)
    options.console().print(table)


def message(options: OutputOptions, text: str) -> None:
    if not options.quiet:
        options.console().print(text, soft_wrap=True)


def timestamp(value: datetime | None) -> str:
    return value.isoformat(timespec="seconds") if value is not None else ""


def confirm_deletion(options: OutputOptions, plan: Deletion, confirmation: str | None) -> UUID:
    resource = plan.resource
    details = [
        ("Project", f"{plan.project.name} ({plan.project.slug})"),
        ("Resource", resource.name),
        ("Confirm with UUID", str(resource.id)),
        ("Targets to delete", str(plan.target_count)),
        ("Scope rules to delete", str(plan.rule_count)),
        ("Endpoints to delete", str(plan.endpoint_count)),
        ("Endpoint sources to delete", str(plan.source_count)),
        ("Discovery runs to delete", str(plan.discovery_count)),
        ("Discovery candidates to delete", str(plan.candidate_count)),
        ("Authentication profiles to delete", str(plan.profile_count)),
        ("Encrypted credentials to delete", str(plan.credential_count)),
        ("Audit events", "Retained"),
    ]
    show_table(options, "Permanent deletion", ("Item", "Impact"), details, always=True)
    if confirmation is None:
        if not sys.stdin.isatty():
            raise InputError(
                "Use --confirm with the displayed resource UUID to permanently delete it."
            )
        confirmation = typer.prompt("Type the resource UUID to permanently delete it")
    identifier = identifier_uuid(confirmation)
    if identifier != resource.id:
        raise InputError("Confirmation does not match the resource UUID. Nothing was deleted.")
    return identifier
