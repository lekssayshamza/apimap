"""Foreground scan execution and persisted progress."""

from asyncio import run
from typing import Annotated
from uuid import UUID

import typer

from apimap.application.assessment_execution import AssessmentExecutor
from apimap.cli.commands.catalog_common import message, show_table, workspace_command
from apimap.domain.assessment.modules import Mode
from apimap.domain.assessment.profiles import builtin_profile
from apimap.shared.exceptions import InputError


def create_scan_cli() -> typer.Typer:
    app = typer.Typer(no_args_is_help=True, rich_markup_mode=None)

    @app.command()
    def start(
        context: typer.Context,
        target: Annotated[UUID, typer.Option(help="Target UUID.")],
        builtin: Annotated[str | None, typer.Option(help="Built-in preset.")] = None,
        profile: Annotated[UUID | None, typer.Option(help="Custom profile UUID.")] = None,
        endpoint: Annotated[list[UUID] | None, typer.Option(help="Approved endpoint UUID.")] = None,
        authentication: Annotated[
            list[UUID] | None, typer.Option(help="Selected auth profile UUID.")
        ] = None,
        confirm_authorized: Annotated[
            bool, typer.Option(help="Explicitly authorize this scan.")
        ] = False,
    ) -> None:
        """Create a persisted scan and execute it in the foreground."""
        with workspace_command(context, AssessmentExecutor) as (service, options):
            if not confirm_authorized:
                raise InputError("Execution requires --confirm-authorized.")
            if (builtin is None) == (profile is None):
                raise InputError("Select exactly one --builtin or --profile.")

            async def execute() -> UUID:
                definition = (
                    await service.profile(profile) if profile else builtin_profile(builtin or "")
                )
                limits = definition.settings.limits
                show_table(
                    options,
                    "Assessment authorization",
                    ("Setting", "Value"),
                    [
                        ("Target", str(target)),
                        ("Profile", definition.name),
                        ("Mode", definition.settings.mode.value),
                        (
                            "Modules",
                            ", ".join(m.module_id for m in definition.settings.modules) or "Empty",
                        ),
                        ("Endpoints", ", ".join(map(str, endpoint or [])) or "Empty"),
                        ("Authentication", ", ".join(map(str, authentication or [])) or "Empty"),
                        ("Requests", str(limits.request_budget)),
                        ("Task requests", str(limits.task_request_budget)),
                        ("Concurrency", str(min(4, limits.max_concurrency))),
                    ],
                )
                scan = await service.create_scan(
                    target,
                    builtin=builtin,
                    profile_id=profile,
                    endpoint_ids=tuple(endpoint or ()),
                    authentication_ids=tuple(authentication or ()),
                    acknowledge_active=definition.settings.mode == Mode.ACTIVE,
                )
                message(options, f"Scan {scan.id}")
                result = await service.execute(target, scan.id)
                message(options, f"Scan {result.status}.")
                return scan.id

            with options.console().status("Executing assessment"):
                run(execute())

    @app.command()
    def status(context: typer.Context, target: UUID, scan: UUID) -> None:
        """Show persisted scan status and task progress."""
        with workspace_command(context, AssessmentExecutor) as (service, options):
            result = run(service.scan(target, scan))
            tasks = run(service.tasks(target, scan))
            message(options, f"Scan {result.id} {result.status}")
            show_table(
                options,
                "Assessment tasks",
                ("Task", "Status", "Attempts"),
                [(task.key, task.status.value, str(task.attempt_count)) for task in tasks],
            )

    @app.command()
    def cancel(context: typer.Context, target: UUID, scan: UUID) -> None:
        """Record a cancellation request for the executor."""
        with workspace_command(context, AssessmentExecutor) as (service, options):
            run(service.cancel(target, scan))
            message(options, "Cancellation requested.")

    @app.command()
    def revoke(context: typer.Context, target: UUID, scan: UUID) -> None:
        """Revoke a scan's execution authorization."""
        with workspace_command(context, AssessmentExecutor) as (service, options):
            run(service.cancel(target, scan, revoke=True))
            message(options, "Authorization revoked.")

    @app.command()
    def resume(
        context: typer.Context,
        target: UUID,
        scan: UUID,
        confirm_authorized: Annotated[
            bool, typer.Option(help="Acknowledge resumed execution.")
        ] = False,
    ) -> None:
        """Resume an interrupted or abandoned scan after policy validation."""
        with workspace_command(context, AssessmentExecutor) as (service, options):
            if not confirm_authorized:
                raise InputError("Resume requires --confirm-authorized.")
            with options.console().status("Resuming assessment"):
                result = run(service.execute(target, scan, resume=True))
            message(options, f"Scan {result.id} {result.status}.")

    return app
