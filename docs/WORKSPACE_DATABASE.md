# Workspace and PostgreSQL

Install APIMAP on Linux with Python 3.13 or 3.14 using the [installation instructions](../README.md). The database commands are available from both a development install and a wheel.

## Workspace

| Purpose | Absolute XDG base | Default APIMAP path |
| --- | --- | --- |
| Configuration | `XDG_CONFIG_HOME` | `~/.config/apimap` |
| Data | `XDG_DATA_HOME` | `~/.local/share/apimap` |
| Cache | `XDG_CACHE_HOME` | `~/.cache/apimap` |
| State | `XDG_STATE_HOME` | `~/.local/state/apimap` |

APIMAP appends `/apimap` to each absolute XDG base. Missing, empty, and relative values use the defaults. `init` prepares the four owner-only directories with mode `0700`. Evidence and report subdirectories are reserved for future use. Workspace configuration paths must be regular files and APIMAP directory roots must be real directories.

`init` preserves existing settings and adds missing database settings when needed. It serializes configuration writes for a workspace and retains generated managed credentials across retries. If provisioning or connectivity fails, resolve the problem and rerun `init`. When an established managed workspace loses `db.env`, restore its original file so APIMAP can find the original Docker project and database password.

## Managed PostgreSQL

Install Docker Engine and Docker Compose v2.20 or later and give your Linux user access to the local daemon. APIMAP uses the local Unix socket, including the rootless socket under an absolute `XDG_RUNTIME_DIR` when present.

```sh
apimap init
apimap db status
apimap db stop
apimap db start
```

Choose managed mode in the wizard. For unattended setup and explicit migration confirmation, use `apimap init --mode managed --non-interactive --yes`. Add `--port` to the first initialization to select an unused local port between 1024 and 65535. Without `--yes`, an unattended run verifies connectivity and leaves migrations pending for `apimap db upgrade`.

The packaged Compose file uses `postgres:18`, a named volume, and a health check. The default listener is `127.0.0.1:55432`. Each workspace has a recorded Compose project identity. `db.env` stores that identity, local port, and a randomly generated database password with mode `0600`. PostgreSQL uses `apimap` as the database and dedicated bootstrap role in this instance. That role has administrative privileges within the managed PostgreSQL instance. Treat Docker daemon access and `db.env` as privileged.

`db stop` stops the service and preserves the container's named data volume. `db start` starts the service, waits for Docker health, and checks a real database connection. `doctor` checks Compose and daemon availability and reports the database state without starting it.

## External PostgreSQL

Provision a dedicated database and a role that can connect and create the Alembic version table in its default schema. Run `apimap init` and choose external mode. When prompted, enter the connection URL in the hidden input. APIMAP stores a URL entered at that prompt in `config.env` with mode `0600`. A URL supplied by environment or working-directory `.env` stays in that source.

For unattended initialization, set `APIMAP_DB_URL` through the environment or a private dotenv file. Then run the database commands.

```sh
apimap init --mode external --non-interactive --yes
apimap db status
apimap doctor
```

Use a PostgreSQL URL with an explicit TCP host, username, and database. For example, `postgresql+psycopg://apimap@127.0.0.1:5432/apimap` identifies a local database without showing a password. `postgresql://` also resolves to the psycopg driver. Percent-encode special characters when embedding the username or password. Keep URLs with credentials out of shell arguments, shell history, and Git.

Remote URLs default to `sslmode=verify-full`. Explicit `verify-ca` and `require` modes are supported for externally managed connections, with their respective libpq verification guarantees. For loopback, the default is `disable`. Use `sslrootcert`, `sslcert`, or `sslkey` in the URL when required by your server. The URL accepts a single TCP endpoint. External service startup and shutdown stay with your PostgreSQL administrator.

## Settings

Explicit CLI overrides take precedence over the environment, working-directory `.env`, workspace `config.env`, and application defaults, in that order. Use UTF-8 dotenv files and literal values. A dotenv file containing `APIMAP_DB_URL` must be owned by the current user and have owner-only permissions. `db.env` belongs to the managed deployment and is read separately from application settings.

| Setting | Default | Purpose |
| --- | --- | --- |
| `APIMAP_DB_MODE` | Unset | `managed` or `external`. A URL implies external mode when mode is unset. |
| `APIMAP_DB_URL` | Unset | External connection URL. Managed connection settings come from `db.env`. |
| `APIMAP_DB_CONNECT_TIMEOUT` | `5` | Connection, pool acquisition, status and migration lock timeout in seconds. Range 1 to 60. |
| `APIMAP_DB_POOL_SIZE` | `5` | Connections retained per invocation. Range 1 to 20. |
| `APIMAP_DB_MAX_OVERFLOW` | `0` | Extra connections allowed while the pool is busy. Range 0 to 20. |
| `APIMAP_DB_START_TIMEOUT` | `60` | Compose readiness timeout in seconds, with a separate bounded subprocess deadline. Range 5 to 300. |
| `APIMAP_LOG_LEVEL` | `WARNING` | Application log level. |

## Command reference and recovery

| Command | Behavior |
| --- | --- |
| `apimap init` | Prepares the workspace, selects or resumes the deployment, connects, and asks before applying migrations. |
| `apimap db status` | Shows database mode, connectivity, PostgreSQL version, current and expected revisions, and pending migrations. |
| `apimap db start` | Starts and verifies the managed service. |
| `apimap db stop` | Stops the managed service and retains its data. |
| `apimap db upgrade` | Applies pending revisions transactionally. An advisory lock serializes concurrent APIMAP upgrades. |
| `apimap doctor` | Reads workspace, deployment, connectivity, and migration status. |

If Docker is unavailable, check the local daemon, Compose version, and socket permissions. If startup reports a port conflict, free the configured port and run `db start` again. If external authentication fails, check your database role, URL encoding, and server access rules. For a permission error on a configuration file, verify ownership and use `chmod 600` on the affected private file. If Alembic reports an unknown revision, check that APIMAP is connected to the intended database and that the installed release contains that migration. The baseline `0001_workspace` creates Alembic's version table only.

Before applying future migrations to valuable data, use PostgreSQL tools such as `pg_dump` to back up the database and verify that it can be restored. APIMAP backup and restore commands are planned. A database backup alone will be insufficient once evidence files or credential-encryption keys exist. Preserve those separately alongside deployment configuration and protect the backups and their credentials. Local permissions limit access by other accounts but cannot protect files from full compromise of the owning account.
