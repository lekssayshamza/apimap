"""Build the APIMAP command tree and map CLI options to presentation."""

from typing import Annotated

import typer

from apimap.cli.commands.assessment import create_scan_cli
from apimap.cli.commands.authentication import create_auth_cli
from apimap.cli.commands.database import create_database_cli
from apimap.cli.commands.discovery import create_discovery_cli
from apimap.cli.commands.doctor import doctor
from apimap.cli.commands.initialize import initialize_command
from apimap.cli.commands.inventory import create_endpoint_cli, create_import_cli
from apimap.cli.commands.modules import create_module_cli
from apimap.cli.commands.profiles import create_profile_cli
from apimap.cli.commands.project import create_project_cli
from apimap.cli.commands.target import create_target_cli
from apimap.cli.output import OutputOptions
from apimap.infrastructure.installation import installed_distribution


def _show_version(options: OutputOptions) -> None:
    try:
        release = installed_distribution().version
        options.console().print(f"APIMAP {release}", soft_wrap=True)
    except Exception as error:
        raise options.fail(error) from None


def create_app() -> typer.Typer:
    """Create a fresh command tree for an invocation."""
    app = typer.Typer(
        name="apimap",
        help="APIMAP · API Discovery & Security Assessment Framework",
        add_completion=False,
        no_args_is_help=True,
        context_settings={"help_option_names": ["-h", "--help"]},
        rich_markup_mode=None,
        pretty_exceptions_enable=False,
    )

    @app.callback(invoke_without_command=True)
    def global_options(
        context: typer.Context,
        no_color: Annotated[
            bool, typer.Option("--no-color", help="Disable terminal colors.")
        ] = False,
        verbose: Annotated[
            bool, typer.Option("--verbose", "-v", help="Show diagnostic detail.")
        ] = False,
        quiet: Annotated[
            bool, typer.Option("--quiet", "-q", help="Suppress successful diagnostics.")
        ] = False,
        version: Annotated[
            bool, typer.Option("--version", "-V", help="Print the installed version.")
        ] = False,
        project: Annotated[
            str | None,
            typer.Option("--project", "-p", help="Use a project slug or UUID for this invocation."),
        ] = None,
    ) -> None:
        options = OutputOptions(no_color=no_color, verbose=verbose, quiet=quiet)
        if version:
            _show_version(options)
            raise typer.Exit()
        if verbose and quiet:
            raise typer.BadParameter("Choose either --verbose or --quiet.")
        if context.invoked_subcommand is None:
            typer.echo(context.get_help())
        context.obj = options
        context.meta["project"] = project

    @app.command("version")
    def version_command(context: typer.Context) -> None:
        """Print the installed APIMAP version."""
        _show_version(context.find_object(OutputOptions) or OutputOptions())

    app.command(short_help="Check the installation, workspace and database read-only.")(doctor)
    app.command("init", short_help="Initialize or resume an APIMAP workspace.")(initialize_command)
    app.add_typer(
        create_database_cli(), name="db", help="Inspect and maintain the workspace database."
    )
    app.add_typer(create_project_cli(), name="project", help="Manage workspace projects.")
    app.add_typer(create_target_cli(), name="target", help="Manage targets and their URL scope.")
    app.add_typer(create_endpoint_cli(), name="endpoint", help="Manage and review API endpoints.")
    app.add_typer(create_import_cli(), name="import", help="Import endpoints from local documents.")
    app.add_typer(create_discovery_cli(), name="discover", help="Inspect bounded target resources.")
    app.add_typer(create_auth_cli(), name="auth", help="Manage authentication profiles.")
    app.add_typer(create_module_cli(), name="module", help="Inspect registered assessment modules.")
    app.add_typer(create_profile_cli(), name="profile", help="Manage assessment profiles.")
    app.add_typer(create_scan_cli(), name="scan", help="Execute and manage assessment scans.")
    return app
