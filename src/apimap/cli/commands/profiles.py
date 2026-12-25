"""Preview and manage project-owned assessment definitions."""

import json
import re
import sys
from asyncio import run
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal, cast
from uuid import UUID

import typer
from pydantic import TypeAdapter, ValidationError
from rich.text import Text

from apimap.application.assessment import Assessment
from apimap.cli.commands.catalog_common import (
    OutputFormat,
    show_json,
    show_table,
    workspace_command,
)
from apimap.cli.commands.profile_definition import read_profile_definition
from apimap.cli.output import OutputOptions
from apimap.domain.assessment.modules import BUILTIN_REGISTRY
from apimap.domain.assessment.profiles import BUILTIN_PROFILES, CustomProfile, ProfileDefinition
from apimap.domain.assessment.scans import RevisionTimestamp
from apimap.domain.catalog import identifier_uuid
from apimap.shared.exceptions import ExitCode, InputError

DefinitionFile = Annotated[Path, typer.Option("--file", help="Complete profile definition JSON.")]
ProfileRevision = Annotated[str, typer.Option("--if-revision", help="Expected profile revision.")]
_REVISION = TypeAdapter[RevisionTimestamp](RevisionTimestamp)
_REVISION_TEXT = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-9]{2})"
)


def _revision(profile: CustomProfile) -> str:
    return cast(str, _REVISION.dump_python(profile.updated_at.astimezone(UTC), mode="json"))


def _parse_revision(value: str) -> datetime:
    if not _REVISION_TEXT.fullmatch(value):
        raise InputError("Use the full timezone-aware revision from profile show.")
    try:
        return _REVISION.validate_json(json.dumps(value), strict=True)
    except ValidationError:
        raise InputError("Use the full timezone-aware revision from profile show.") from None


def _compatibility(profile: ProfileDefinition) -> str | None:
    try:
        profile.settings.resolved(BUILTIN_REGISTRY, check_contracts=True)
    except ValidationError:
        return "The stored configuration violates the current module schema."
    except ValueError as error:
        return str(error)
    return None


def _identity(profile: ProfileDefinition) -> str:
    return str(profile.id) if isinstance(profile, CustomProfile) else profile.name


def _summary(profile: ProfileDefinition) -> dict[str, object]:
    return {
        "id": _identity(profile),
        "kind": "custom" if isinstance(profile, CustomProfile) else "builtin",
        "name": profile.name,
        "mode": profile.settings.mode.value,
        "max_risk": profile.settings.max_risk.name.lower(),
        "module_ids": [selection.module_id for selection in profile.settings.modules],
        "project_id": str(profile.project_id) if isinstance(profile, CustomProfile) else None,
        "revision": _revision(profile) if isinstance(profile, CustomProfile) else None,
    }


def _show_profile(
    profile: ProfileDefinition,
    options: OutputOptions,
    format: Literal["table", "json"],
) -> None:
    diagnostic = _compatibility(profile)
    settings = profile.settings
    if format == "json":
        show_json(
            profile={
                **_summary(profile),
                "definition": {
                    "name": profile.name,
                    "description": profile.description,
                    "settings": settings.model_dump(mode="json"),
                },
                "compatibility": {"compatible": diagnostic is None, "diagnostic": diagnostic},
            }
        )
        return
    limits = settings.limits
    show_table(
        options,
        "Stored assessment profile",
        ("Field", "Value"),
        [
            ("Kind", "Custom" if isinstance(profile, CustomProfile) else "Built-in"),
            ("ID", Text(_identity(profile))),
            ("Name", Text(profile.name)),
            ("Description", Text(profile.description or "—")),
            (
                "Project UUID",
                str(profile.project_id) if isinstance(profile, CustomProfile) else "—",
            ),
            ("Revision (UTC)", _revision(profile) if isinstance(profile, CustomProfile) else "—"),
            ("Mode", settings.mode.value),
            ("Maximum risk", settings.max_risk.name.lower()),
            ("Requested scan request budget", str(limits.request_budget)),
            ("Requested task request budget", str(limits.task_request_budget)),
            ("Requested concurrency", str(limits.max_concurrency)),
            ("Current module compatibility", Text(diagnostic or "Compatible")),
        ],
        always=True,
    )
    show_table(
        options,
        "Stored module selections",
        ("Module", "Options"),
        [
            (
                selection.module_id,
                Text(
                    json.dumps(selection.model_dump(mode="json")["configuration"], sort_keys=True)
                ),
            )
            for selection in settings.modules
        ]
        or [("No modules selected", "—")],
        always=True,
    )


def _report_saved(options: OutputOptions, profile: CustomProfile) -> None:
    show_table(
        options,
        "Saved assessment profile",
        ("Field", "Value"),
        [
            ("Name", Text(profile.name)),
            ("UUID", str(profile.id)),
            ("Revision (UTC)", _revision(profile)),
        ],
        always=True,
    )


def _can_confirm_interactively() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()


def _interactive_deletion(options: OutputOptions, profile: CustomProfile) -> None:
    show_table(
        options,
        "Permanent assessment profile deletion",
        ("Field", "Value"),
        [
            ("Name", Text(profile.name)),
            ("UUID", str(profile.id)),
            ("Revision (UTC)", _revision(profile)),
        ],
        always=True,
    )
    typer.echo("Type the profile UUID to permanently delete it: ", nl=False)
    try:
        line = sys.stdin.readline(128)
    except (EOFError, KeyboardInterrupt):
        raise typer.Exit(ExitCode.CANCELLED) from None
    confirmation = line.rstrip("\r\n")
    if not line.endswith("\n") or not confirmation:
        raise typer.Exit(ExitCode.CANCELLED)
    if confirmation != str(profile.id):
        raise InputError("Confirmation does not match the profile UUID.")


def create_profile_cli() -> typer.Typer:
    app = typer.Typer(no_args_is_help=True, rich_markup_mode=None)

    @app.command("list")
    def list_profiles(
        context: typer.Context,
        kind: Annotated[Literal["all", "builtin", "custom"], typer.Option()] = "all",
        format: OutputFormat = "table",
    ) -> None:
        """List built-in presets or profiles in the selected project."""
        options = context.find_object(OutputOptions) or OutputOptions()
        profiles: list[ProfileDefinition] = []
        if kind != "custom":
            profiles.extend(BUILTIN_PROFILES[name] for name in sorted(BUILTIN_PROFILES))
        if kind != "builtin":
            with workspace_command(context, Assessment) as (service, _):
                profiles.extend(run(service.profiles()))
        if format == "json":
            show_json(profiles=[_summary(profile) for profile in profiles])
            return
        show_table(
            options,
            "Assessment profiles",
            ("Kind", "ID", "Name", "Mode", "Risk", "Modules"),
            [
                (
                    "Custom" if isinstance(profile, CustomProfile) else "Built-in",
                    Text(_identity(profile)),
                    Text(profile.name),
                    profile.settings.mode.value,
                    profile.settings.max_risk.name.lower(),
                    ", ".join(selection.module_id for selection in profile.settings.modules)
                    or "No modules selected",
                )
                for profile in profiles
            ]
            or [("—", "—", "No custom profiles", "—", "—", "—")],
            always=True,
        )

    @app.command()
    def show(context: typer.Context, profile: str, format: OutputFormat = "table") -> None:
        """Inspect a built-in preset or a custom profile UUID."""
        options = context.find_object(OutputOptions) or OutputOptions()
        profile_id = identifier_uuid(profile)
        if profile_id is None:
            builtin = BUILTIN_PROFILES.get(profile)
            if builtin is None:
                raise options.fail(
                    InputError("Use a built-in assessment profile name or a custom profile UUID.")
                )
            _show_profile(builtin, options, format)
            return
        with workspace_command(context, Assessment) as (service, _):
            _show_profile(run(service.profile(profile_id)), options, format)

    @app.command()
    def copy(context: typer.Context, builtin_name: str, new_name: str) -> None:
        """Copy a built-in preset to an independent custom profile."""
        with workspace_command(context, Assessment) as (service, options):
            _report_saved(options, run(service.copy_profile(builtin_name, new_name)))

    @app.command()
    def create(context: typer.Context, file: DefinitionFile) -> None:
        """Create a custom profile from a complete JSON definition."""
        with workspace_command(context, Assessment) as (service, options):
            definition = read_profile_definition(file)
            _report_saved(options, run(service.create_profile(definition)))

    @app.command()
    def update(
        context: typer.Context, profile_id: UUID, file: DefinitionFile, if_revision: ProfileRevision
    ) -> None:
        """Replace a custom profile if its revision is unchanged."""
        with workspace_command(context, Assessment) as (service, options):
            revision = _parse_revision(if_revision)
            definition = read_profile_definition(file)
            updated = run(
                service.update_profile(profile_id, definition, expected_revision=revision)
            )
            _report_saved(options, updated)

    @app.command()
    def delete(
        context: typer.Context,
        profile_id: UUID,
        confirm: Annotated[UUID | None, typer.Option(help="Confirm with the profile UUID.")] = None,
        if_revision: Annotated[str | None, typer.Option(help="Expected profile revision.")] = None,
    ) -> None:
        """Permanently delete a custom profile after UUID and revision confirmation."""
        with workspace_command(context, Assessment) as (service, options):
            if confirm is None:
                if if_revision is not None or not _can_confirm_interactively():
                    raise InputError("Scripted deletion requires both --confirm and --if-revision.")
                profile = run(service.profile(profile_id))
                _interactive_deletion(options, profile)
                revision = profile.updated_at
            else:
                if if_revision is None:
                    raise InputError("Scripted deletion requires both --confirm and --if-revision.")
                if confirm != profile_id:
                    raise InputError("Confirmation does not match the profile UUID.")
                revision = _parse_revision(if_revision)
            run(service.delete_profile(profile_id, expected_revision=revision))
            if not options.quiet:
                options.console().print(
                    "Deleted the assessment profile. Historical scans are retained."
                )

    return app
