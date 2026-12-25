# APIMAP

APIMAP (API Discovery & Security Assessment Framework) is a local-first command-line project for API discovery and security assessment on Linux.

APIMAP provides a persistent endpoint inventory with local OpenAPI imports, manual registration, review, and JSON export. Milestone 4 adds a standalone HTTP transport for explicit, scope-checked GET requests. Security assessment remains planned.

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
apimap project create --name Payments --slug payments
apimap project use payments
apimap target add --name production-api --url https://api.example.com
apimap target scope add production-api --exclude-path /admin/
apimap target scope preview production-api --url https://api.example.com/v2/users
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

## Projects, targets, and scope

`project use` saves a project UUID in the workspace. Put `--project SLUG_OR_UUID` before a command to override it for that invocation. Target names are scoped to their project. Archiving preserves records. Permanent delete shows the impact and requires the exact resource UUID.

Scope preview evaluates the target scheme, effective port, hostname, and path without contacting the candidate URL or resolving DNS. Subdomains require explicit opt-in, and exclusions always win. See the [scope management guide](docs/SCOPE_MANAGEMENT.md) for commands, URL normalization, and limitations.

## Endpoint inventory

```sh
apimap db upgrade
apimap import openapi ./api.yaml --target production-api
apimap endpoint add --target production-api --method GET --path /v1/health
apimap endpoint list --target production-api --status pending
apimap endpoint export --target production-api --format json
```

Imports read a local OpenAPI 3.0 or 3.1 JSON/YAML file and preserve provenance when endpoints deduplicate. Imported routes begin pending. Manual registration and approval check current scope without contacting the target. See the [inventory guide](docs/ENDPOINT_INVENTORY.md) for path templates, references, metadata reconciliation, and review.

## HTTP transport

`apimap target show TARGET` displays the target's private-network and loopback policy. Both are disabled by default. For a target explicitly authorized to reach a lab service, review the proposed changes before enabling either exception.

```sh
apimap db upgrade
apimap target edit local-lab --allow-loopback
apimap target show local-lab
```

These commands only manage stored policy. The [transport guide](docs/HTTP_TRANSPORT.md) describes the Python interface, connection validation, resource limits, and limitations.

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

## Passive discovery

Milestone 5 provides bounded root, robots, sitemap, and referenced JavaScript inspection. Run apimap discover run --target TARGET --confirm-authorized after applying migrations. Inspect persisted results with discover list, discover show RUN_UUID, and discover candidates RUN_UUID.

See the [passive discovery guide](docs/PASSIVE_DISCOVERY.md).

## Authentication profiles

Run `apimap init --yes` to prepare the workspace key and apply migrations.
`apimap auth add --target TARGET` uses masked prompts. An approved concrete GET
endpoint can be tested with `apimap auth test PROFILE --endpoint "GET /api/me" --confirm-authorized`.
See the [authentication guide](docs/AUTHENTICATION.md) for profile management, key recovery
limits, and verification behavior.

## Assessment module catalog and profiles

Run `apimap module list` or `apimap module show MODULE_ID` to inspect installed
modules offline. List immutable presets with `apimap profile list --kind builtin`.
Use `apimap --project PROJECT profile list` for project profiles and
`apimap --project PROJECT profile create --file definition.json` to create one.
Review a custom profile against a target with `apimap scan plan --target TARGET_UUID
--profile PROFILE_UUID --endpoint ENDPOINT_UUID`.

See the [catalog and profile command examples](docs/CLI_SPEC.md#11-module-catalog-and-assessment-profiles).

## Controlled crawling and GET validation

Use `apimap discover run --target TARGET --crawl --validate-get --confirm-authorized` for bounded same-origin traversal and GET candidate observations. Forms remain unvalidated and observations leave endpoint review decisions intact.

See the [controlled crawling guide](docs/CONTROLLED_CRAWLING.md).
