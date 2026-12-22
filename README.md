# APIMAP

APIMAP (API Discovery & Security Assessment Framework) is a local-first command-line project for API discovery and security assessment on Linux.

Milestone 1 provides workspace initialization, PostgreSQL connectivity, and Alembic migrations. API discovery, security assessment, and application data models are planned for later milestones.

## Development installation

Use Python 3.13 or 3.14. From the repository root, create a virtual environment and install the development extra.

```sh
python3.14 -m venv .venv
source .venv/bin/activate
python -m pip install -c .github/ci-constraints.txt -e '.[dev]'
```

Use `python3.13` in the first command if that is the version you have. For an installation with only runtime dependencies, use `python -m pip install .` inside a virtual environment.

## CLI

```sh
apimap --help
apimap --version
apimap version
apimap init
apimap doctor
apimap db status
apimap db upgrade
```

Place global options before the command. `--no-color` disables color in command output. `--verbose` (`-v`) enables debug events and shows stack frames for unexpected errors. `--quiet` (`-q`) suppresses successful diagnostics and still prints errors. The version commands print the installed package version regardless of local settings.

`apimap init` can start an APIMAP-managed PostgreSQL 18 service through Docker Compose or connect to an existing PostgreSQL database. It asks for confirmation before applying migrations. Use `apimap init --mode managed --non-interactive --yes` for unattended managed setup. `apimap db start` and `apimap db stop` control the managed service. Stopping it preserves its volume.

`doctor` checks the installation, workspace permissions, effective settings, and required dependencies. With a configured database, it opens a read-only PostgreSQL transaction to check connectivity and migrations. It also checks Docker availability in managed mode. On a fresh installation, missing optional files, directories, and developer tools are informational.

| Exit code | Meaning |
| --- | --- |
| `0` | Success |
| `1` | General application error |
| `2` | Invalid arguments or configuration |
| `3` | PostgreSQL, migration, or managed deployment error |
| `6` | Cancelled with Ctrl-C |
| `7` | A required dependency is unavailable |

## Configuration

APIMAP uses XDG paths and defaults to `~/.config/apimap`, `~/.local/share/apimap`, `~/.cache/apimap`, and `~/.local/state/apimap`. Initialization creates the workspace roots with owner-only permissions. Configuration comes from `config.env` in the configuration directory and `.env` in the working directory. See the [workspace and database guide](docs/WORKSPACE_DATABASE.md) for settings, external PostgreSQL setup, and troubleshooting.

`APIMAP_LOG_LEVEL` defaults to `WARNING`. It accepts `DEBUG`, `INFO`, `WARNING`, `ERROR`, and `CRITICAL`, with case and surrounding whitespace ignored. Effective settings are resolved in this order, from highest to lowest priority.

1. Explicit CLI overrides, such as `init --mode`, and output flags.
2. Environment variables such as `APIMAP_LOG_LEVEL`.
3. `.env` in the working directory.
4. `config.env` in the user configuration directory.
5. Built-in defaults.

Dotenv files support comments and quoted literal values. Keep PostgreSQL credentials in a private local file or the environment. The hidden external URL prompt saves the URL in the workspace configuration with owner-only permissions. See [`.env.example`](.env.example) for the available settings.

## Quality checks

```sh
python -m pip check
python -m ruff check .
python -m ruff format --check .
python -m mypy
python -m pytest --cov --cov-report=term-missing
python -m pre_commit validate-config
```

See the [contribution guide](CONTRIBUTING.md) for local hooks and integration tests, and the [engineering specification](docs/README.md) for the project design.
