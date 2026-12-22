"""Workspace PostgreSQL lifecycle and status use cases."""

from asyncio import run
from dataclasses import dataclass

from apimap.infrastructure.configuration import DatabaseMode, Settings, load_workspace_settings
from apimap.infrastructure.database.managed import Compose, ManagedDatabase, load_managed
from apimap.infrastructure.database.migration import (
    DatabaseStatus,
    inspect_database,
    upgrade_database,
)
from apimap.infrastructure.database.session import DatabaseOptions
from apimap.infrastructure.database.url import parse_database_url
from apimap.infrastructure.workspace import WorkspacePaths, resolve_workspace
from apimap.shared.exceptions import ConfigurationError, DatabaseError


@dataclass(frozen=True)
class DatabaseTarget:
    mode: DatabaseMode
    options: DatabaseOptions
    deployment: ManagedDatabase | None = None


def configured_database(paths: WorkspacePaths, settings: Settings) -> DatabaseTarget:
    mode = settings.database_mode
    if mode is None:
        raise ConfigurationError("No database mode is configured. Run apimap init first.")
    if mode == DatabaseMode.MANAGED:
        deployment = load_managed(paths)
        if deployment is None:
            raise ConfigurationError(
                "Managed db.env is missing. Run apimap init to complete setup."
            )
        url = deployment.url
    else:
        deployment = None
        if settings.db_url is None:
            raise ConfigurationError("Set APIMAP_DB_URL for external mode, then rerun the command.")
        url = parse_database_url(settings.db_url.get_secret_value())
    return DatabaseTarget(
        mode,
        DatabaseOptions(
            url, settings.db_connect_timeout, settings.db_pool_size, settings.db_max_overflow
        ),
        deployment,
    )


def inspect_target(target: DatabaseTarget) -> DatabaseStatus:
    try:
        return run(inspect_database(target.options))
    except DatabaseError as error:
        raise DatabaseError(
            f"{target.mode.capitalize()} PostgreSQL check failed. {error}"
        ) from None


def database_status() -> tuple[DatabaseMode, DatabaseStatus]:
    paths = resolve_workspace()
    target = configured_database(paths, load_workspace_settings(paths))
    return target.mode, inspect_target(target)


def _managed_target(target: DatabaseTarget) -> ManagedDatabase:
    if target.deployment is None:
        raise ConfigurationError(
            "APIMAP manages only its own PostgreSQL service. Use your external service controls."
        )
    return target.deployment


def start_database() -> tuple[DatabaseMode, DatabaseStatus]:
    paths = resolve_workspace()
    settings = load_workspace_settings(paths)
    target = configured_database(paths, settings)
    deployment = _managed_target(target)
    Compose().start(paths, deployment, settings.db_start_timeout)
    return target.mode, inspect_target(target)


def stop_database() -> None:
    paths = resolve_workspace()
    target = configured_database(paths, load_workspace_settings(paths))
    deployment = _managed_target(target)
    Compose().stop(paths, deployment)


def apply_migrations(target: DatabaseTarget) -> DatabaseStatus:
    return run(upgrade_database(target.options))


def upgrade() -> tuple[DatabaseMode, DatabaseStatus]:
    paths = resolve_workspace()
    target = configured_database(paths, load_workspace_settings(paths))
    return target.mode, apply_migrations(target)
