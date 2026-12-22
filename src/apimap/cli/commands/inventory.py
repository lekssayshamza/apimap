"""Local OpenAPI import and endpoint inventory commands."""

import json
from asyncio import run
from pathlib import Path
from typing import Annotated, Literal
from uuid import UUID

import typer

from apimap.application.inventory import EndpointDetail, Inventory
from apimap.cli.commands.catalog_common import message, show_table, workspace_command
from apimap.cli.output import OutputOptions
from apimap.domain.endpoints import EndpointSource, ReviewStatus
from apimap.shared.exceptions import ExitCode


def _source_json(source: EndpointSource) -> dict[str, object]:
    record = source.record
    return {
        "id": str(source.id),
        "source_type": record.kind,
        "source_identifier": record.identifier,
        "source_location": record.location,
        "document_hash": record.document_hash,
        "document_title": record.document_title,
        "document_version": record.document_version,
        "first_seen_at": source.first_seen_at.isoformat(),
        "last_seen_at": source.last_seen_at.isoformat(),
    }


def _endpoint_json(detail: EndpointDetail) -> dict[str, object]:
    endpoint = detail.entry.endpoint
    operation = endpoint.operation
    return {
        "id": str(endpoint.id),
        "project_id": str(endpoint.project_id),
        "target_id": str(endpoint.target_id),
        "target_name": detail.entry.target_name,
        "method": operation.key.method,
        "path": operation.key.path,
        "summary": operation.summary,
        "operation_id": operation.operation_id,
        "review_status": endpoint.review_status,
        "review_note": endpoint.review_note,
        "reviewed_at": endpoint.reviewed_at.isoformat() if endpoint.reviewed_at else None,
        "reviewed_by": endpoint.reviewed_by,
        "created_at": endpoint.created_at.isoformat(),
        "updated_at": endpoint.updated_at.isoformat(),
        "metadata": operation.metadata.model_dump(mode="json") if operation.metadata else {},
        "sources": [_source_json(source) for source in detail.sources],
    }


def _show_endpoint(options: OutputOptions, detail: EndpointDetail) -> None:
    if options.quiet:
        return
    data = _endpoint_json(detail)
    data["project_slug"] = detail.project.slug
    console = options.console()
    show_table(
        options,
        f"{data['method']} {data['path']}",
        ("Field", "Value"),
        (
            (key.replace("_", " ").capitalize(), str(value) if value is not None else "")
            for key, value in data.items()
            if key not in {"metadata", "sources"}
        ),
    )
    console.print("Operation metadata", style="bold cyan")
    console.print_json(json.dumps(data["metadata"]))
    console.print("Sources", style="bold cyan")
    console.print_json(json.dumps(data["sources"]))


TargetFilter = Annotated[
    str | None, typer.Option("--target", help="Filter by target name or UUID.")
]
StatusFilter = Annotated[
    ReviewStatus | None, typer.Option("--status", help="Filter by review status.")
]


def create_endpoint_cli() -> typer.Typer:
    app = typer.Typer(no_args_is_help=True, rich_markup_mode=None)

    @app.command()
    def add(
        context: typer.Context,
        target: Annotated[str, typer.Option("--target", help="Target name or UUID.")],
        method: Annotated[str, typer.Option("--method", help="Standard HTTP method.")],
        path: Annotated[str, typer.Option("--path", help="Endpoint path or route template.")],
        summary: Annotated[
            str | None, typer.Option("--summary", help="Public operation summary.")
        ] = None,
    ) -> None:
        """Register an in-scope endpoint and its manual provenance."""
        with workspace_command(context, Inventory) as (inventory, options):
            entry = run(inventory.add(target, method, path, summary))
            key = entry.endpoint.operation.key
            message(
                options,
                f"{key.method} {key.path} · {entry.endpoint.id} · {entry.endpoint.review_status}",
            )

    @app.command("list")
    def list_endpoints(
        context: typer.Context,
        target: TargetFilter = None,
        status: StatusFilter = None,
    ) -> None:
        """List endpoints in the selected project."""
        with workspace_command(context, Inventory) as (inventory, options):
            entries = run(inventory.entries(target_id=target, status=status))
            show_table(
                options,
                "Endpoint inventory",
                ("UUID", "Method", "Path", "Target", "Review", "Sources"),
                (
                    (
                        str(entry.endpoint.id),
                        entry.endpoint.operation.key.method,
                        entry.endpoint.operation.key.path,
                        entry.target_name,
                        entry.endpoint.review_status,
                        str(entry.source_count),
                    )
                    for entry in entries
                ),
            )

    @app.command()
    def show(context: typer.Context, endpoint: UUID) -> None:
        """Show an endpoint's metadata, review, and provenance."""
        with workspace_command(context, Inventory) as (inventory, options):
            _show_endpoint(options, run(inventory.show(endpoint)))

    def review(
        context: typer.Context, endpoint: UUID, status: ReviewStatus, note: str | None
    ) -> None:
        with workspace_command(context, Inventory) as (inventory, options):
            detail = run(inventory.show(endpoint))
            key = detail.entry.endpoint.operation.key
            message(
                options,
                f"Reviewing {key.method} {key.path} on {detail.entry.target_name} ({endpoint}).",
            )
            result = run(inventory.review(endpoint, status, note))
            message(options, f"Endpoint {result.endpoint.id} is {result.endpoint.review_status}.")

    @app.command()
    def approve(context: typer.Context, endpoint: UUID) -> None:
        """Approve an endpoint after evaluating its current target scope."""
        review(context, endpoint, ReviewStatus.APPROVED, None)

    @app.command()
    def reject(
        context: typer.Context,
        endpoint: UUID,
        note: Annotated[
            str | None, typer.Option("--note", help="Optional public review note.")
        ] = None,
    ) -> None:
        """Reject an endpoint with an optional review note."""
        review(context, endpoint, ReviewStatus.REJECTED, note)

    @app.command()
    def export(
        context: typer.Context,
        target: TargetFilter = None,
        status: StatusFilter = None,
        format: Annotated[
            Literal["json"], typer.Option("--format", help="Export format.")
        ] = "json",
    ) -> None:
        """Export the selected project's inventory as machine-readable JSON."""
        with workspace_command(context, Inventory) as (inventory, _):
            project, details = run(inventory.export(target_id=target, status=status))
            typer.echo(
                json.dumps(
                    {
                        "project": {"id": str(project.id), "slug": project.slug},
                        "endpoints": [_endpoint_json(detail) for detail in details],
                    },
                    ensure_ascii=True,
                    indent=2,
                )
            )

    return app


def create_import_cli() -> typer.Typer:
    app = typer.Typer(no_args_is_help=True, rich_markup_mode=None)

    @app.command()
    def openapi(
        context: typer.Context,
        file: Path,
        target: Annotated[str, typer.Option("--target", help="Target name or UUID.")],
    ) -> None:
        """Import a local OpenAPI 3.0 or 3.1 JSON or YAML document."""
        with workspace_command(context, Inventory) as (inventory, options):
            imported = run(inventory.import_openapi(file, target))
            counts = imported.persistence
            doc = imported.document
            show_table(
                options,
                "OpenAPI import",
                ("Result", "Count"),
                (
                    ("Operations discovered", str(doc.discovered)),
                    ("Duplicate operations within document", str(doc.duplicates)),
                    ("Endpoints created", str(counts.created)),
                    ("Existing endpoints deduplicated", str(counts.deduplicated)),
                    ("Sources created", str(counts.sources_created)),
                    ("Sources updated", str(counts.sources_updated)),
                    ("Invalid or unsupported entries", str(len(doc.issues))),
                ),
                always=bool(doc.issues),
            )
            if doc.issues:
                console = options.console(stderr=True)
                for issue in doc.issues:
                    console.print(f"{issue.location}: {issue.reason}", soft_wrap=True)
                raise typer.Exit(
                    ExitCode.PARTIAL if counts.endpoint_ids else ExitCode.INVALID_INPUT
                )

    return app
