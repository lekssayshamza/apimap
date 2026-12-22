# Contributing to APIMAP

Set up and activate a Python 3.13 or 3.14 virtual environment as described in the [README](README.md). Install the development extra with the CI constraints so the tools match CI.

```sh
python -m pre_commit install
python -m pre_commit run --all-files
```

Run Git with the virtual environment active so the local hooks can find Ruff and mypy. Before opening a pull request, run the quality commands in the README. Use `python -m ruff format .` to fix formatting.

Keep CLI parsing and presentation separate from command logic. Add tests for new behavior and regressions, using temporary directories and local fixtures. Follow the active milestone and its implementing brief. [Implementation roadmap](docs/IMPLEMENTATION_ROADMAP.md) · [Milestone 1 ADR](docs/adr/0002-workspace-postgresql.md)

When changing dependencies, refresh the CI constraints and verify the resulting installation on both supported Python versions. The constraints file records the command used to generate it. Development and CI installs use standard pip.

## PostgreSQL integration tests

The default test run skips the PostgreSQL integration tests unless `TEST_APIMAP_POSTGRES_URL` is set. To run them, provision an isolated local PostgreSQL server with an `apimap_test` maintenance database and a test role that can create databases. Supply the connection URL from a private source, then run `python -m pytest -m postgres`. The fixture accepts loopback hosts only and creates a uniquely named database per test, then drops that test database. CI provisions an isolated service for each Python version.

## Migrations

Generate a revision from the repository root with `python -m alembic -c alembic.ini revision -m "describe the change"`, then edit the generated file. Keep a single head and give each revision a stable identifier. Test the upgrade on a fresh database and on an isolated database at the previous revision. Apply and inspect migrations with `apimap db upgrade` and `apimap db status`. Revision files ship inside the wheel. The [database guide](docs/WORKSPACE_DATABASE.md) describes the installed workflow.
