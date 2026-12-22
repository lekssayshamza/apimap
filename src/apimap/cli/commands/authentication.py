"""Interactive authentication profile management and safe result presentation."""

import json
import sys
import warnings
from asyncio import run
from getpass import GetPassWarning
from typing import Annotated
from uuid import UUID

import typer

from apimap.application.authentication import Authentication
from apimap.cli.commands.catalog_common import message, show_table, workspace_command
from apimap.domain.authentication import AuthMethod, Credentials, Profile
from apimap.shared.exceptions import ExitCode, InputError

TargetOption = Annotated[str | None, typer.Option(help="Target name or UUID.")]


def _profile_data(profile: Profile) -> dict[str, str | None]:
    return {
        "id": str(profile.id),
        "project_id": str(profile.project_id),
        "target_id": str(profile.target_id),
        "target": profile.target_name,
        "name": profile.name,
        "method": profile.method,
        "description": profile.description,
        "role": profile.role,
        "status": profile.status,
        "created_at": profile.created_at.isoformat(),
        "updated_at": profile.updated_at.isoformat(),
    }


def _prompt_credentials(method: AuthMethod) -> Credentials:
    def hidden(label: str) -> str:
        with warnings.catch_warnings():
            warnings.simplefilter("error", GetPassWarning)
            try:
                return str(typer.prompt(label, hide_input=True))
            except GetPassWarning:
                raise InputError("This terminal cannot safely mask credential input.") from None

    if method == AuthMethod.BEARER:
        return Credentials(method, (("token", hidden("Bearer token")),))
    if method == AuthMethod.BASIC:
        return Credentials(
            method,
            (
                ("username", hidden("Username")),
                ("password", hidden("Password")),
            ),
        )
    if method == AuthMethod.COOKIE:
        return Credentials(method, ((hidden("Cookie name"), hidden("Cookie value")),))
    if method == AuthMethod.API_KEY:
        return Credentials(method, ((hidden("API key header name"), hidden("API key value")),))

    fields = []
    for _ in range(16):
        fields.append((hidden("Header name"), hidden("Header value")))
        if len(fields) == 16 or not typer.confirm("Add another header?", default=False):
            break
    return Credentials(method, tuple(fields))


def _require_interactive_credentials() -> None:
    if not sys.stdin.isatty():
        raise InputError("Credential entry requires an interactive terminal with masked input.")


def create_auth_cli() -> typer.Typer:
    app = typer.Typer(no_args_is_help=True, rich_markup_mode=None)

    @app.command()
    def add(
        context: typer.Context,
        target: Annotated[str, typer.Option(help="Target name or UUID in the active project.")],
    ) -> None:
        """Create an authentication profile using masked credential prompts."""
        with workspace_command(context, Authentication) as (service, options):
            _require_interactive_credentials()
            name = typer.prompt("Profile name")
            labels = ", ".join(AuthMethod)
            try:
                method = AuthMethod(typer.prompt(f"Authentication method ({labels})"))
            except ValueError:
                raise InputError(f"Choose one of these authentication methods: {labels}.") from None
            role = typer.prompt("Role label (optional)", default="", show_default=False)
            description = typer.prompt("Description (optional)", default="", show_default=False)
            profile = run(
                service.add(
                    target,
                    name,
                    _prompt_credentials(method),
                    description=description,
                    role=role,
                )
            )
            message(options, f"Created profile {profile.name} ({profile.id}).")

    @app.command("list")
    def list_profiles(context: typer.Context, target: TargetOption = None) -> None:
        """List profile metadata for the selected project."""
        with workspace_command(context, Authentication) as (service, options):
            profiles = run(service.list_profiles(target))
            show_table(
                options,
                "Authentication profiles",
                ("UUID", "Name", "Target", "Method", "Role", "Status", "Created", "Updated"),
                (
                    (
                        str(p.id),
                        p.name,
                        p.target_name,
                        p.method,
                        p.role or "",
                        p.status,
                        p.created_at.isoformat(timespec="seconds"),
                        p.updated_at.isoformat(timespec="seconds"),
                    )
                    for p in profiles
                ),
            )

    @app.command()
    def show(
        context: typer.Context,
        profile: str,
        target: TargetOption = None,
        json_output: Annotated[
            bool, typer.Option("--json", help="Print profile metadata as JSON.")
        ] = False,
    ) -> None:
        """Show profile metadata by name or UUID."""
        with workspace_command(context, Authentication) as (service, options):
            data = _profile_data(run(service.show(profile, target)))
            if json_output:
                typer.echo(json.dumps(data))
            else:
                show_table(
                    options,
                    "Authentication profile",
                    ("Field", "Value"),
                    ((key, value or "") for key, value in data.items()),
                )

    @app.command()
    def update(
        context: typer.Context,
        profile: str,
        target: TargetOption = None,
        name: Annotated[str | None, typer.Option(help="New profile name.")] = None,
        description: Annotated[
            str | None, typer.Option(help="Description or empty to clear.")
        ] = None,
        role: Annotated[str | None, typer.Option(help="Role label or empty to clear.")] = None,
        replace_credentials: Annotated[
            bool, typer.Option(help="Replace credentials using masked prompts.")
        ] = False,
    ) -> None:
        """Update profile metadata or explicitly replace credentials."""
        with workspace_command(context, Authentication) as (service, options):
            selected = run(service.show(profile, target))
            credentials = None
            if replace_credentials:
                _require_interactive_credentials()
                credentials = _prompt_credentials(selected.method)
            updated = run(
                service.update(
                    str(selected.id),
                    name=name,
                    description=description,
                    role=role,
                    credentials=credentials,
                )
            )
            message(options, f"Updated profile {updated.name} ({updated.id}).")

    @app.command()
    def test(
        context: typer.Context,
        profile: str,
        endpoint: Annotated[
            str, typer.Option(help='Approved concrete endpoint, e.g. "GET /api/me".')
        ],
        target: TargetOption = None,
        confirm_authorized: Annotated[
            bool, typer.Option(help="Confirm authorization for this one authenticated GET.")
        ] = False,
    ) -> None:
        """Send one authenticated GET to an approved endpoint and report its status."""
        with workspace_command(context, Authentication) as (service, options):
            result = run(
                service.test(profile, endpoint, authorized=confirm_authorized, target_name=target)
            )
            if result.error is not None:
                message(
                    options, f"HTTP status: {result.status}" if result.status else "No HTTP status."
                )
                options.console(stderr=True).print(result.error.value)
                raise typer.Exit(ExitCode.ERROR)
            message(options, f"HTTP {result.status}. {result.interpretation}")

    @app.command()
    def delete(
        context: typer.Context,
        profile: str,
        target: TargetOption = None,
        confirm: Annotated[UUID | None, typer.Option(help="Confirm with the profile UUID.")] = None,
    ) -> None:
        """Permanently delete a profile and its encrypted credentials."""
        with workspace_command(context, Authentication) as (service, options):
            selected = run(service.show(profile, target))
            show_table(
                options,
                "Permanent authentication profile deletion",
                ("Field", "Value"),
                (
                    ("Profile", selected.name),
                    ("Target", selected.target_name),
                    ("Confirm with UUID", str(selected.id)),
                    ("Encrypted credentials", "Deleted"),
                ),
                always=True,
            )
            if confirm is None:
                if not sys.stdin.isatty():
                    raise InputError("Pass --confirm with the displayed profile UUID.")
                confirmed = typer.prompt("Type the profile UUID to permanently delete it")
            else:
                confirmed = str(confirm)
            if confirmed != str(selected.id):
                raise InputError("Confirmation does not match the profile UUID.")
            run(service.delete(selected.id))
            message(options, "Deleted the profile and encrypted credentials.")

    return app
