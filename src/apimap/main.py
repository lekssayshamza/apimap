"""Console entry point for APIMAP."""

import sys

from apimap.shared.exceptions import ExitCode


def main() -> int:
    """Run the CLI and return a process exit status."""
    if any(
        scheme in argument.lower()
        for argument in sys.argv[1:]
        for scheme in ("postgresql://", "postgresql+psycopg://")
    ):
        print(
            "Error: Supply the database URL through configuration or the hidden init prompt.",
            file=sys.stderr,
        )
        return ExitCode.INVALID_INPUT

    try:
        from apimap.cli.app import create_app
        from apimap.cli.output import OutputOptions
    except ImportError:
        print(
            "Error: APIMAP could not load its runtime dependencies. "
            "Reinstall APIMAP in this environment.",
            file=sys.stderr,
        )
        return ExitCode.MISSING_DEPENDENCY

    try:
        create_app()()
    except KeyboardInterrupt:
        pass
    except SystemExit as error:
        if error.code != 130:  # Typer maps KeyboardInterrupt to this status.
            raise
    except Exception as error:
        return OutputOptions().fail(error).exit_code
    else:
        return ExitCode.SUCCESS

    OutputOptions(no_color=True).console(stderr=True).print("Cancelled.")
    return ExitCode.CANCELLED


if __name__ == "__main__":
    raise SystemExit(main())
