"""Invocation-scoped async SQLAlchemy engines, connections, and sessions."""

from asyncio import timeout
from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass, field

from psycopg import Error as PsycopgError
from sqlalchemy.engine import URL
from sqlalchemy.exc import DBAPIError, SQLAlchemyError
from sqlalchemy.ext.asyncio import (
    AsyncConnection,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from apimap.shared.exceptions import DatabaseError


@dataclass(frozen=True)
class DatabaseOptions:
    url: URL = field(repr=False)
    connect_timeout: int
    pool_size: int
    max_overflow: int


def translate_database_error(error: Exception) -> DatabaseError:
    original = error.orig if isinstance(error, DBAPIError) else error
    if isinstance(original, PsycopgError):
        state = original.sqlstate
        # libpq connection failures can occur before psycopg receives a SQLSTATE.
        detail = str(original).lower()
        if (
            state in {"28000", "28P01"}
            or any(
                phrase in detail
                for phrase in (
                    "password authentication failed",
                    "no password supplied",
                    "authentication failed",
                    "no pg_hba.conf entry",
                )
            )
            or ("role " in detail and "does not exist" in detail)
        ):
            return DatabaseError(
                "PostgreSQL authentication failed. Check the username, password and access rules."
            )
        if state == "3D000" or ("database " in detail and "does not exist" in detail):
            return DatabaseError(
                "The configured database does not exist. Create it on the PostgreSQL server first."
            )
        if state == "55P03":
            return DatabaseError(
                "Timed out waiting for a PostgreSQL lock. Retry when other operations finish."
            )
        if state == "42501":
            return DatabaseError(
                "The database role lacks the privileges required for this operation."
            )
    if isinstance(error, TimeoutError):
        return DatabaseError(
            "PostgreSQL timed out. Check the server and APIMAP_DB_CONNECT_TIMEOUT."
        )
    return DatabaseError(
        "PostgreSQL operation failed. Check the server, connection settings and TLS configuration."
    )


class Database:
    def __init__(self, options: DatabaseOptions) -> None:
        self._timeout = options.connect_timeout
        self._engine = create_async_engine(
            options.url,
            connect_args={"connect_timeout": options.connect_timeout},
            pool_size=options.pool_size,
            max_overflow=options.max_overflow,
            pool_timeout=options.connect_timeout,
            pool_pre_ping=True,
            hide_parameters=True,
        )
        self._sessions = async_sessionmaker(self._engine, expire_on_commit=False)

    @asynccontextmanager
    async def connection(self) -> AsyncIterator[AsyncConnection]:
        try:
            async with AsyncExitStack() as stack:
                async with timeout(self._timeout):
                    connection = await stack.enter_async_context(self._engine.connect())
                yield connection
        except (SQLAlchemyError, PsycopgError, OSError) as error:
            raise translate_database_error(error) from None

    @asynccontextmanager
    async def session(self) -> AsyncIterator[AsyncSession]:
        """Yield a session with an acquired connection. The caller owns the transaction."""
        try:
            async with self._sessions() as session:
                yield session
        except (SQLAlchemyError, PsycopgError, OSError) as error:
            raise translate_database_error(error) from None

    async def dispose(self) -> None:
        await self._engine.dispose()


@asynccontextmanager
async def open_database(options: DatabaseOptions) -> AsyncIterator[Database]:
    """Create and dispose a database on the same event loop as its caller."""
    try:
        database = Database(options)
        try:
            yield database
        finally:
            await database.dispose()
    except (SQLAlchemyError, PsycopgError, OSError) as error:
        raise translate_database_error(error) from None
