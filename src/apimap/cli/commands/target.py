"""CLI for targets and their effective URL scope."""

import sys
from asyncio import run
from typing import Annotated
from uuid import UUID

import typer

from apimap.application.catalog import TargetChanges
from apimap.cli.commands.catalog_common import (
    catalog_command,
    confirm_deletion,
    message,
    show_table,
    timestamp,
)
from apimap.domain.catalog import Status
from apimap.domain.scope import Category, Effect
from apimap.shared.exceptions import ExitCode, InputError


def _create_scope_cli() -> typer.Typer:
    app = typer.Typer(no_args_is_help=True, rich_markup_mode=None)

    @app.command()
    def show(context: typer.Context, target: str) -> None:
        """Show a target's default policy and persisted scope rules."""
        with catalog_command(context) as (catalog, options):
            scope = run(catalog.target_scope(target))
            item = scope.target
            message(
                options,
                f"Target {item.name} ({item.id}) · {item.root.text} · "
                f"project {scope.project_status} · target {item.status} · "
                f"subdomains {'included' if item.include_subdomains else 'excluded'}",
            )
            message(
                options, "Rules apply within the target scheme and port. Exclusions always win."
            )
            show_table(
                options,
                "Scope rules",
                ("UUID", "Effect", "Category", "Pattern", "Enabled", "Description"),
                (
                    (
                        str(rule.id),
                        rule.effect,
                        rule.category,
                        rule.pattern,
                        "yes" if rule.enabled else "no",
                        rule.description or "",
                    )
                    for rule in scope.rules
                ),
            )

    @app.command()
    def add(
        context: typer.Context,
        target: str,
        allow_host: Annotated[str | None, typer.Option(help="Allow an exact hostname.")] = None,
        exclude_host: Annotated[str | None, typer.Option(help="Exclude an exact hostname.")] = None,
        allow_path: Annotated[
            str | None, typer.Option(help="Allow a path prefix by segment.")
        ] = None,
        exclude_path: Annotated[
            str | None, typer.Option(help="Exclude a path prefix by segment.")
        ] = None,
        description: Annotated[str | None, typer.Option(help="Optional rule description.")] = None,
    ) -> None:
        """Add one explicit host or path rule."""
        with catalog_command(context) as (catalog, options):
            choices = [
                (effect, category, value)
                for effect, category, value in (
                    (Effect.ALLOW, Category.HOST, allow_host),
                    (Effect.EXCLUDE, Category.HOST, exclude_host),
                    (Effect.ALLOW, Category.PATH, allow_path),
                    (Effect.EXCLUDE, Category.PATH, exclude_path),
                )
                if value is not None
            ]
            if len(choices) != 1:
                raise InputError(
                    "Supply one of --allow-host, --exclude-host, --allow-path or --exclude-path."
                )
            effect, category, pattern = choices[0]
            rule = run(catalog.add_rule(target, effect, category, pattern, description))
            message(
                options, f"Added {rule.effect} {rule.category} rule {rule.pattern} ({rule.id})."
            )

    def change(context: typer.Context, target: str, rule: UUID, enabled: bool | None) -> None:
        with catalog_command(context) as (catalog, options):
            changed = run(catalog.change_rule(target, rule, enabled=enabled))
            action = "Removed" if enabled is None else "Enabled" if enabled else "Disabled"
            message(options, f"{action} scope rule {changed.id}.")

    @app.command()
    def remove(context: typer.Context, target: str, rule: UUID) -> None:
        """Remove a scope rule by UUID."""
        change(context, target, rule, None)

    @app.command()
    def enable(context: typer.Context, target: str, rule: UUID) -> None:
        """Enable a scope rule by UUID."""
        change(context, target, rule, True)

    @app.command()
    def disable(context: typer.Context, target: str, rule: UUID) -> None:
        """Disable a scope rule by UUID without removing it."""
        change(context, target, rule, False)

    @app.command()
    def preview(
        context: typer.Context,
        target: str,
        url: Annotated[
            list[str], typer.Option("--url", help="Candidate HTTP(S) URL. Repeat to check several.")
        ],
    ) -> None:
        """Evaluate candidate URLs locally and explain each decision."""
        with catalog_command(context) as (catalog, options):
            decisions = run(catalog.preview_scope(target, url))
            denied = any(not decision.allowed for decision in decisions)
            show_table(
                options,
                "Scope preview",
                ("#", "Candidate", "Decision", "Policy", "Rule UUID", "Reason"),
                (
                    (
                        str(index),
                        (
                            item.normalized.origin
                            + item.normalized.path
                            + (" [query omitted]" if item.normalized.query else "")
                        )
                        if item.normalized
                        else "Invalid URL",
                        "Allowed" if item.allowed else "Denied",
                        item.policy,
                        str(item.rule.id) if item.rule else "",
                        item.reason,
                    )
                    for index, item in enumerate(decisions, 1)
                ),
                always=denied,
            )
            if denied:
                raise typer.Exit(ExitCode.SCOPE_DENIED)

    return app


def create_target_cli() -> typer.Typer:
    app = typer.Typer(no_args_is_help=True, rich_markup_mode=None)
    app.add_typer(_create_scope_cli(), name="scope", help="Manage and preview target scope.")

    @app.command()
    def add(
        context: typer.Context,
        url: Annotated[str | None, typer.Option(help="Absolute HTTP(S) target root URL.")] = None,
        name: Annotated[
            str | None, typer.Option(help="Target name. Defaults to the canonical hostname.")
        ] = None,
        description: Annotated[
            str | None, typer.Option(help="Optional target description.")
        ] = None,
        include_subdomains: Annotated[
            bool, typer.Option("--include-subdomains", help="Include root-host subdomains.")
        ] = False,
    ) -> None:
        """Register a target in the selected project."""
        with catalog_command(context) as (catalog, options):
            if url is None:
                if not sys.stdin.isatty():
                    raise InputError("Supply --url when adding a target non-interactively.")
                url = typer.prompt("Target root URL")
            item = run(catalog.create_target(name, url, description, include_subdomains))
            message(
                options, f"Created target {item.name} ({item.id}) in project {item.project_id}."
            )

    @app.command("list")
    def list_targets(
        context: typer.Context,
        status: Annotated[Status | None, typer.Option(help="Filter by active or archived.")] = None,
    ) -> None:
        """List targets in the selected project."""
        with catalog_command(context) as (catalog, options):
            project, rows = run(catalog.targets(status))
            show_table(
                options,
                f"Targets in {project.slug}",
                ("Name", "Root URL", "Status", "UUID"),
                ((row.name, row.root.text, row.status, str(row.id)) for row in rows),
            )

    @app.command()
    def show(context: typer.Context, target: str) -> None:
        """Show target details by name or UUID within the selected project."""
        with catalog_command(context) as (catalog, options):
            scope = run(catalog.target_scope(target))
            item = scope.target
            show_table(
                options,
                "Target",
                ("Field", "Value"),
                [
                    ("Name", item.name),
                    ("UUID", str(item.id)),
                    ("Project UUID", str(item.project_id)),
                    ("Root URL", item.root.text),
                    ("Hostname", item.root.host),
                    ("Description", item.description or ""),
                    ("Status", item.status),
                    ("Project status", scope.project_status),
                    ("Include subdomains", "yes" if item.include_subdomains else "no"),
                    ("Allow private networks", "yes" if item.allow_private_networks else "no"),
                    ("Allow loopback", "yes" if item.allow_loopback else "no"),
                    ("Created", timestamp(item.created_at)),
                    ("Updated", timestamp(item.updated_at)),
                    ("Archived", timestamp(item.archived_at)),
                ],
            )

    @app.command()
    def edit(
        context: typer.Context,
        target: str,
        name: Annotated[str | None, typer.Option(help="Set the target name.")] = None,
        url: Annotated[str | None, typer.Option(help="Set the root URL.")] = None,
        description: Annotated[
            str | None, typer.Option(help="Set the description. Use an empty value to clear it.")
        ] = None,
        include_subdomains: Annotated[
            bool | None,
            typer.Option(
                "--include-subdomains/--no-include-subdomains",
                help="Enable or disable root-host subdomains.",
            ),
        ] = None,
        allow_private_networks: Annotated[
            bool | None,
            typer.Option(
                "--allow-private-networks/--no-allow-private-networks",
                help="Allow or deny RFC 1918 and IPv6 ULA destinations.",
            ),
        ] = None,
        allow_loopback: Annotated[
            bool | None,
            typer.Option(
                "--allow-loopback/--no-allow-loopback",
                help="Allow or deny loopback destinations independently.",
            ),
        ] = None,
        yes: Annotated[bool, typer.Option("--yes", help="Confirm the shown scope change.")] = False,
    ) -> None:
        """Edit target metadata or explicitly confirm a scope change."""
        with catalog_command(context) as (catalog, options):
            changes = TargetChanges(
                name=name,
                url=url,
                description=description,
                include_subdomains=include_subdomains,
                allow_private_networks=allow_private_networks,
                allow_loopback=allow_loopback,
            )
            if changes == TargetChanges():
                raise InputError("Supply at least one change. See apimap target edit --help.")
            change = run(catalog.plan_edit(target, changes))
            before, after = change.before, change.after
            if before == after:
                message(options, "The target already has these settings.")
                return
            rows = [
                ("Name", before.name, after.name),
                ("Root URL", before.root.text, after.root.text),
                ("Description", before.description or "", after.description or ""),
                (
                    "Include subdomains",
                    str(before.include_subdomains),
                    str(after.include_subdomains),
                ),
                (
                    "Allow private networks",
                    str(before.allow_private_networks),
                    str(after.allow_private_networks),
                ),
                ("Allow loopback", str(before.allow_loopback), str(after.allow_loopback)),
            ]
            show_table(
                options,
                f"Proposed changes to {before.name}",
                ("Field", "Current", "Proposed"),
                (row for row in rows if row[1] != row[2]),
                always=change.changes_scope,
            )
            if change.changes_scope and not yes:
                if not sys.stdin.isatty():
                    raise InputError(
                        "Pass --yes to confirm the displayed scope changes in non-interactive use."
                    )
                if not typer.confirm("Apply these scope changes?", default=False):
                    raise typer.Exit(ExitCode.CANCELLED)
                yes = True
            result = run(catalog.edit_target(change, confirm_scope=yes))
            message(options, f"Updated target {result.name} ({result.id}).")

    @app.command()
    def archive(context: typer.Context, target: str) -> None:
        """Archive a target and preserve its scope rules."""
        with catalog_command(context) as (catalog, options):
            item = run(catalog.archive_target(target))
            message(options, f"Target {item.name} is archived. Its scope rules are preserved.")

    @app.command()
    def delete(
        context: typer.Context,
        target: str,
        confirm: Annotated[
            str | None, typer.Option(help="Confirm with this target's exact UUID.")
        ] = None,
    ) -> None:
        """Permanently delete a target and its rules, endpoints, and sources."""
        with catalog_command(context) as (catalog, options):
            plan = run(catalog.prepare_deletion(target=target))
            resource_id = confirm_deletion(options, plan, confirm)
            run(catalog.delete(plan, resource_id))
            message(options, f"Deleted target {plan.resource.name} ({resource_id}).")

    return app
