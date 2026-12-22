# ADR 0002 · Workspace and PostgreSQL foundation

## Status

Accepted for Milestone 1.

## Decisions

- The Milestone 1 brief moves the PostgreSQL connection, Compose service, and Alembic baseline into the workspace milestone. The engineering roadmap continues to describe the broader persistence milestone and its domain repositories. This change covers infrastructure and lifecycle commands only.
- Resolve all four workspace roots using XDG Linux conventions. Prepare them as owner-only directories and publish configuration changes atomically under a workspace initialization lock. Keep the managed Compose identity, port, and generated password in `db.env`, and retain the same values across retries.
- Use SQLAlchemy 2.0's async engine with psycopg 3 and keep connection and session lifetimes inside an invocation. The infrastructure layer translates driver failures into value-free application errors. Keep application orchestration and CLI rendering separate from SQL and Compose execution.
- Package the Compose definition and Alembic revisions with the wheel. Use a dedicated PostgreSQL 18 instance bound to loopback for managed mode. Docker commands target the recorded project through a local Unix socket. External mode uses the configured PostgreSQL URL and leaves service management to its owner.
- Inspect revisions in a read-only transaction. Pass a synchronous view of the async driver connection into Alembic for upgrades, preserving PostgreSQL's transactional migration behavior. Lock upgrades per database and refuse unknown migration history. The baseline records a revision with no domain schema.

## Scope

Configuration editing commands, machine-readable CLI output, database backup and restore, domain data, and APIMAP credential management remain future work. The database password used to connect to managed PostgreSQL is deployment configuration.
