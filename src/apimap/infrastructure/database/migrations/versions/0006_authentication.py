"""Add target-owned authentication profiles and encrypted credentials."""

import sqlalchemy as sa
from alembic import op

revision = "0006_authentication"
down_revision = "0005_discovery"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "auth_profiles",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("project_id", sa.Uuid(), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("method", sa.String(12), nullable=False),
        sa.Column("description", sa.String(2000)),
        sa.Column("role", sa.String(120)),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.ForeignKeyConstraint(
            ["project_id", "target_id"],
            ["targets.project_id", "targets.id"],
            ondelete="CASCADE",
            name="fk_auth_profiles_target",
        ),
        sa.UniqueConstraint("project_id", "target_id", "id", name="uq_auth_profiles_owner"),
        sa.UniqueConstraint("project_id", "target_id", "name", name="uq_auth_profiles_name"),
        sa.CheckConstraint("length(btrim(name)) > 0", name="ck_auth_profiles_name"),
        sa.CheckConstraint(
            "method IN ('bearer','api-key','basic','headers','cookie')",
            name="ck_auth_profiles_method",
        ),
    )
    op.create_table(
        "encrypted_credentials",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("project_id", sa.Uuid(), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("profile_id", sa.Uuid(), nullable=False),
        sa.Column("version", sa.SmallInteger(), nullable=False),
        sa.Column("nonce", sa.LargeBinary(), nullable=False),
        sa.Column("ciphertext", sa.LargeBinary(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.ForeignKeyConstraint(
            ["project_id", "target_id", "profile_id"],
            ["auth_profiles.project_id", "auth_profiles.target_id", "auth_profiles.id"],
            ondelete="CASCADE",
            name="fk_encrypted_credentials_profile",
        ),
        sa.UniqueConstraint("project_id", "target_id", "profile_id", name="uq_credential_profile"),
        sa.CheckConstraint("version = 1", name="ck_encrypted_credential_version"),
        sa.CheckConstraint(
            "octet_length(nonce) = 12 AND octet_length(ciphertext) BETWEEN 17 AND 250000",
            name="ck_encrypted_credential_lengths",
        ),
    )
    op.add_column("audit_events", sa.Column("profile_id", sa.Uuid()))


def downgrade() -> None:
    op.execute(
        "DO $$ BEGIN IF EXISTS (SELECT 1 FROM auth_profiles) THEN "
        "RAISE EXCEPTION 'Remove authentication profiles explicitly before downgrade'; "
        "END IF; END $$"
    )
    op.drop_column("audit_events", "profile_id")
    op.drop_table("encrypted_credentials")
    op.drop_table("auth_profiles")
