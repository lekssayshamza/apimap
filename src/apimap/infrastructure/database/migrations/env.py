"""Use the synchronous facade of APIMAP's async PostgreSQL connection."""

from alembic import context
from alembic.util import CommandError
from sqlalchemy import Connection


def run_migrations() -> None:
    connection = context.config.attributes.get("connection")
    if not isinstance(connection, Connection):
        raise CommandError("Use apimap db upgrade to apply migrations.")

    context.configure(connection=connection)
    with context.begin_transaction():
        context.run_migrations()


run_migrations()
