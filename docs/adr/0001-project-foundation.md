# ADR 0001 · Project foundation

## Status

Accepted for Milestone 0.

## Decisions

- Support Python 3.13 and 3.14 on Linux. Setuptools builds the `src/` package and declares its version and supported Python range. The CLI reads those values from installed metadata.
- Use Typer for command parsing and Rich for diagnostic presentation. Keep `doctor` checks in the application layer so tests and callers can run them without terminal output. Keep CLI help plain text so global color settings and redirected output have predictable behavior.
- Use XDG configuration paths and Pydantic Settings for non-secret runtime settings. Doctor treats absent configuration as a valid first-run state and reports inaccessible paths and invalid effective settings with exit code `2`.
- Use standard logging on stderr with a filter that accepts only registered event names without attached values or exceptions. Verbose unexpected errors expose frame locations and omit exception text and locals.
- Run quality checks in GitHub Actions on both supported Python versions. Constrain the CI dependency graph and use the same project tool configuration in pre-commit.

## Scope

The Milestone 0 brief includes an initial settings model and `doctor` alongside packaging. The [implementation roadmap](../IMPLEMENTATION_ROADMAP.md) places workspace creation, full configuration commands, and initialization in Milestone 1.
