"""Create the endpoint inventory and its provenance records."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0003_inventory"
down_revision = "0002_catalog"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "endpoints",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("project_id", sa.Uuid(), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("method", sa.String(7), nullable=False),
        sa.Column("path", sa.String(2048), nullable=False),
        sa.Column("summary", sa.String(512)),
        sa.Column("operation_id", sa.String(256)),
        sa.Column(
            "operation_metadata", JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")
        ),
        sa.Column("review_status", sa.String(8), nullable=False, server_default="pending"),
        sa.Column("review_note", sa.String(2000)),
        sa.Column("reviewed_at", sa.DateTime(timezone=True)),
        sa.Column("reviewed_by", sa.BigInteger()),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.ForeignKeyConstraint(
            ["project_id", "target_id"],
            ["targets.project_id", "targets.id"],
            name="fk_endpoints_target_project",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("target_id", "method", "path", name="uq_endpoints_target_route"),
        sa.UniqueConstraint("project_id", "target_id", "id", name="uq_endpoints_ownership"),
        sa.CheckConstraint(
            "method IN ('GET','HEAD','POST','PUT','DELETE','CONNECT','OPTIONS','TRACE','PATCH')",
            name="ck_endpoints_method",
        ),
        sa.CheckConstraint("path LIKE '/%'", name="ck_endpoints_absolute_path"),
        sa.CheckConstraint(
            "jsonb_typeof(operation_metadata) = 'object'", name="ck_endpoints_metadata"
        ),
        sa.CheckConstraint(
            "(review_status = 'pending' AND reviewed_at IS NULL AND reviewed_by IS NULL "
            "AND review_note IS NULL) OR (review_status IN ('approved','rejected') "
            "AND reviewed_at IS NOT NULL AND reviewed_by IS NOT NULL)",
            name="ck_endpoints_review",
        ),
    )
    op.create_index("ix_endpoints_project_status", "endpoints", ["project_id", "review_status"])
    op.create_table(
        "endpoint_sources",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("project_id", sa.Uuid(), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("endpoint_id", sa.Uuid(), nullable=False),
        sa.Column("source_type", sa.String(7), nullable=False),
        sa.Column("source_identifier", sa.String(64), nullable=False),
        sa.Column("source_location", sa.String(8192)),
        sa.Column("document_hash", sa.String(64)),
        sa.Column("document_title", sa.String(256)),
        sa.Column("document_version", sa.String(128)),
        sa.Column(
            "first_seen_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "last_seen_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.ForeignKeyConstraint(
            ["project_id", "target_id", "endpoint_id"],
            ["endpoints.project_id", "endpoints.target_id", "endpoints.id"],
            name="fk_endpoint_sources_ownership",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "endpoint_id", "source_type", "source_identifier", name="uq_endpoint_sources_identity"
        ),
        sa.CheckConstraint(
            "(source_type = 'manual' AND source_identifier = 'manual' AND document_hash IS NULL "
            "AND source_location IS NULL AND document_title IS NULL AND document_version IS NULL) "
            "OR (source_type = 'openapi' AND document_hash IS NOT NULL "
            "AND document_hash ~ '^[0-9a-f]{64}$' AND source_identifier ~ '^[0-9a-f]{64}$' "
            "AND source_location IS NOT NULL AND source_location LIKE '#/paths/%')",
            name="ck_endpoint_sources_kind",
        ),
        sa.CheckConstraint("last_seen_at >= first_seen_at", name="ck_endpoint_sources_seen"),
    )
    op.create_index(
        "ix_endpoint_sources_ownership",
        "endpoint_sources",
        ["project_id", "target_id", "endpoint_id"],
    )
    op.add_column("audit_events", sa.Column("endpoint_id", sa.Uuid(), nullable=True))


def downgrade() -> None:
    op.drop_column("audit_events", "endpoint_id")
    op.drop_table("endpoint_sources")
    op.drop_table("endpoints")
