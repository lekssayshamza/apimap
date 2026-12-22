"""Rich presentation and safe error reporting for the CLI."""

from dataclasses import dataclass
from pathlib import Path
from traceback import walk_tb

import typer
from rich.console import Console

from apimap.shared.exceptions import ApimapError, ExitCode


@dataclass(frozen=True)
class OutputOptions:
    no_color: bool = False
    verbose: bool = False
    quiet: bool = False

    def console(self, *, stderr: bool = False) -> Console:
        return Console(
            stderr=stderr,
            color_system=None if self.no_color else "auto",
            highlight=False,
            markup=False,
        )

    def fail(self, error: Exception) -> typer.Exit:
        console = self.console(stderr=True)
        if isinstance(error, ApimapError):
            console.print(f"Error: {error}", style="red", soft_wrap=True)
            return typer.Exit(error.exit_code)

        console.print("Error: APIMAP encountered an unexpected error.", style="red", soft_wrap=True)
        if self.verbose:
            console.print("Traceback (frames only):", style="dim")
            for frame, line in walk_tb(error.__traceback__):
                location = Path(frame.f_code.co_filename).name
                console.print(f"  {location}:{line} in {frame.f_code.co_name}", soft_wrap=True)
        else:
            console.print("Run again with --verbose for diagnostic frames.", soft_wrap=True)
        return typer.Exit(ExitCode.ERROR)
