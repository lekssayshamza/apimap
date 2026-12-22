"""Render the local installation and configuration diagnostics."""

import typer
from rich.table import Table
from rich.text import Text

from apimap.application.doctor import CheckStatus, run_doctor
from apimap.cli.output import OutputOptions
from apimap.infrastructure.configuration import LogLevel
from apimap.infrastructure.logging import LogEvent, create_logger
from apimap.shared.exceptions import ExitCode


def doctor(context: typer.Context) -> None:
    """Check this installation and its local configuration without making changes."""
    options = context.find_object(OutputOptions) or OutputOptions()
    try:
        report = run_doctor()
        if not options.quiet:
            level = LogLevel.DEBUG if options.verbose else report.log_level
            create_logger(level).debug(LogEvent.DOCTOR_FINISHED)

            table = Table(title="APIMAP Doctor", title_style="bold cyan", header_style="bold")
            table.add_column("Check")
            table.add_column("Status", no_wrap=True)
            table.add_column("Details")
            styles = {CheckStatus.OK: "green", CheckStatus.INFO: "dim", CheckStatus.ERROR: "red"}
            for check in report.checks:
                table.add_row(
                    check.name, Text(check.status, style=styles[check.status]), check.detail
                )
            options.console(stderr=report.exit_code != ExitCode.SUCCESS).print(table)
        elif report.exit_code != ExitCode.SUCCESS:
            console = options.console(stderr=True)
            for check in report.checks:
                if check.status == CheckStatus.ERROR:
                    console.print(f"{check.name}: {check.detail}", style="red", soft_wrap=True)
    except Exception as error:
        raise options.fail(error) from None

    if report.exit_code != ExitCode.SUCCESS:
        raise typer.Exit(report.exit_code)
