"""Persist restrictive-by-default target destination policy."""

import sqlalchemy as sa
from alembic import op

revision = "0004_transport_policy"
down_revision = "0003_inventory"
branch_labels = None
depends_on = None


def upgrade() -> None:
    for column in ("allow_private_networks", "allow_loopback"):
        op.add_column(
            "targets", sa.Column(column, sa.Boolean(), nullable=False, server_default=sa.false())
        )


def downgrade() -> None:
    op.drop_column("targets", "allow_loopback")
    op.drop_column("targets", "allow_private_networks")
