# APIMAP

APIMAP (API Discovery & Security Assessment Framework) is a local-first command-line project for API discovery and security assessment on Linux.

Milestone 0 provides the installable CLI, validated local settings, and read-only diagnostics. API discovery, HTTP scanning, vulnerability checks, database persistence, and credential management are planned. They are not implemented yet.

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
apimap doctor
apimap --no-color --verbose doctor
apimap --quiet doctor
```

Place global options before the command. `--no-color` disables color in command output. `--verbose` (`-v`) enables debug events and shows stack frames for unexpected errors. `--quiet` (`-q`) suppresses successful diagnostics and still prints errors. The version commands print the installed package version regardless of local settings.

`doctor` checks the installed package and Python version, the user configuration directory, both optional configuration files, and the effective settings. It lists optional development tools installed in the same Python environment. Missing optional files, directories, or development tools are informational. Diagnostics do not create files or directories, install anything, start services, or contact the network.

| Exit code | Meaning |
| --- | --- |
| `0` | Success |
| `1` | General application error |
| `2` | Invalid arguments or configuration |
| `6` | Cancelled with Ctrl-C |
| `7` | APIMAP installation or Python prerequisite unavailable |

## Configuration

The configuration directory is `$XDG_CONFIG_HOME/apimap` when `XDG_CONFIG_HOME` is an absolute path. It defaults to `~/.config/apimap`. APIMAP looks for `config.env` there and `.env` in the working directory. Both files are optional UTF-8 dotenv files. To try local configuration, copy [`.env.example`](.env.example) to `.env` and edit it.

`APIMAP_LOG_LEVEL` defaults to `WARNING`. It accepts `DEBUG`, `INFO`, `WARNING`, `ERROR`, and `CRITICAL`, with case and surrounding whitespace ignored. Effective settings are resolved in this order, from highest to lowest priority.

1. CLI output flags such as `--verbose` and `--quiet`.
2. Environment variables such as `APIMAP_LOG_LEVEL`.
3. `.env` in the working directory.
4. `config.env` in the user configuration directory.
5. Built-in defaults.

Only recognized APIMAP settings are loaded. Dotenv files use `KEY=VALUE` assignments and support comments and quoted values. Use literal values because APIMAP reads these files without variable substitution. Keep credentials and other sensitive values out of APIMAP configuration.

## Quality checks

```sh
python -m pip check
python -m ruff check .
python -m ruff format --check .
python -m mypy
python -m pytest --cov --cov-report=term-missing
python -m pre_commit validate-config
```

See the [contribution guide](CONTRIBUTING.md) for local hooks and the [engineering specification](docs/README.md) for the project design.
