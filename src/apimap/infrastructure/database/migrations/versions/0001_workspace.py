"""Establish the APIMAP migration baseline."""

revision = "0001_workspace"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Record the initial revision with no domain tables."""


def downgrade() -> None:
    """The baseline has no domain objects to remove."""
