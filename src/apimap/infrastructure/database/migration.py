"""Read-only revision inspection and transactional Alembic upgrades."""

from asyncio import timeout
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from importlib.resources import as_file, files

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from alembic.util import CommandError
from sqlalchemy import Connection, text
from sqlalchemy.exc import SQLAlchemyError

from apimap.infrastructure.database.session import (
    DatabaseOptions,
    open_database,
    translate_database_error,
)
from apimap.shared.exceptions import DatabaseError

_MIGRATION_LOCK = 0x4150494D4150


@dataclass(frozen=True)
class MigrationState:
    current: tuple[str, ...]
    heads: tuple[str, ...]

    @property
    def pending(self) -> bool:
        return self.current != self.heads


@dataclass(frozen=True)
class DatabaseStatus:
    version: str
    migration: MigrationState | None
    migration_error: str | None = None


@contextmanager
def migration_config() -> Iterator[Config]:
    with as_file(files(__package__).joinpath("migrations")) as directory:
        # ConfigParser treats percent signs as interpolation, including in paths.
        config = Config()
        config.set_main_option("script_location", str(directory).replace("%", "%%"))
        yield config


def _status(connection: Connection, config: Config) -> DatabaseStatus:
    version_num = int(connection.execute(text("SHOW server_version_num")).scalar_one())
    version = f"{version_num // 10000}.{version_num % 10000}"
    try:
        migration = MigrationContext.configure(connection)
        current = tuple(sorted(migration.get_current_heads()))
        scripts = ScriptDirectory.from_config(config)
        heads = tuple(sorted(scripts.get_heads()))
        for revision in current:
            script = scripts.get_revision(revision)
            if script is None or script.revision != revision:
                raise CommandError("Unknown installed revision")
    except CommandError:
        return DatabaseStatus(
            version,
            None,
            "The migration history is unknown. Check the database and APIMAP release.",
        )
    except SQLAlchemyError as error:
        return DatabaseStatus(version, None, str(translate_database_error(error)))
    return DatabaseStatus(version, MigrationState(current, heads))


async def inspect_database(options: DatabaseOptions) -> DatabaseStatus:
    try:
        with migration_config() as config:
            async with open_database(options) as database, database.connection() as connection:
                async with timeout(options.connect_timeout):
                    await connection.execute(text("SET TRANSACTION READ ONLY"))
                    return await connection.run_sync(_status, config)
    except TimeoutError as error:
        raise translate_database_error(error) from None
    except CommandError:
        raise DatabaseError(
            "Could not inspect the migration state. Check the installed APIMAP migrations."
        ) from None


def _apply(connection: Connection, config: Config) -> DatabaseStatus:
    before = _status(connection, config)
    if before.migration is None:
        raise DatabaseError(
            before.migration_error or "Could not inspect the current migration revision."
        )
    if not before.migration.pending:
        return before
    config.attributes["connection"] = connection
    command.upgrade(config, "head")
    after = _status(connection, config)
    if after.migration is None or after.migration.pending:
        raise DatabaseError("The database did not reach the expected Alembic revision.")
    return after


async def upgrade_database(options: DatabaseOptions) -> DatabaseStatus:
    try:
        with migration_config() as config:
            async with (
                open_database(options) as database,
                database.connection() as connection,
                connection.begin(),
            ):
                await connection.execute(
                    text("SELECT set_config('lock_timeout', :limit, true)"),
                    {"limit": f"{options.connect_timeout}s"},
                )
                await connection.execute(
                    text("SELECT pg_advisory_xact_lock(:key)"), {"key": _MIGRATION_LOCK}
                )
                return await connection.run_sync(_apply, config)
    except CommandError:
        raise DatabaseError(
            "Alembic could not apply the migration. Check the installed migration history."
        ) from None
