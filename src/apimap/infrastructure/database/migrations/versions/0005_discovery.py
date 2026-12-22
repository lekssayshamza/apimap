"""Add bounded discovery runs and candidates, preserving inventory provenance."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0005_discovery"
down_revision = "0004_transport_policy"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "discovery_runs",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("project_id", sa.Uuid(), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("status", sa.String(10), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True)),
        sa.Column("details", JSONB(), nullable=False),
        sa.ForeignKeyConstraint(
            ["project_id", "target_id"], ["targets.project_id", "targets.id"], ondelete="CASCADE"
        ),
        sa.UniqueConstraint("project_id", "target_id", "id", name="uq_discovery_run_owner"),
        sa.CheckConstraint(
            "status IN ('PENDING','RUNNING','COMPLETED','PARTIAL','FAILED','CANCELLED')",
            name="ck_discovery_status",
        ),
    )
    op.create_table(
        "discovery_candidates",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("project_id", sa.Uuid(), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("run_id", sa.Uuid(), nullable=False),
        sa.Column("url", sa.String(2048), nullable=False),
        sa.Column("method", sa.String(7)),
        sa.Column("review_status", sa.String(8), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("details", JSONB(), nullable=False),
        sa.ForeignKeyConstraint(
            ["project_id", "target_id", "run_id"],
            ["discovery_runs.project_id", "discovery_runs.target_id", "discovery_runs.id"],
            ondelete="CASCADE",
        ),
        sa.UniqueConstraint(
            "run_id",
            "url",
            "method",
            name="uq_discovery_candidate",
            postgresql_nulls_not_distinct=True,
        ),
        sa.CheckConstraint("review_status = 'pending'", name="ck_discovery_candidate_review"),
    )
    op.drop_constraint("ck_endpoint_sources_kind", "endpoint_sources")
    op.create_check_constraint(
        "ck_endpoint_sources_kind",
        "endpoint_sources",
        "(source_type = 'manual' AND source_identifier = 'manual' AND document_hash IS NULL "
        "AND source_location IS NULL AND document_title IS NULL AND document_version IS NULL) "
        "OR (source_type = 'openapi' AND document_hash IS NOT NULL "
        "AND source_location IS NOT NULL AND document_hash ~ '^[0-9a-f]{64}$' "
        "AND source_identifier ~ '^[0-9a-f]{64}$' AND source_location LIKE '#/paths/%') "
        "OR (source_type = 'passive' AND source_identifier ~ '^[0-9a-f]{64}$' "
        "AND source_location IS NOT NULL AND document_hash IS NULL "
        "AND document_title IS NULL AND document_version IS NULL)",
    )


def downgrade() -> None:
    # Provenance is retained. Refuse a downgrade while passive sources exist.
    op.execute(
        "DO $$ BEGIN IF EXISTS (SELECT 1 FROM endpoint_sources WHERE source_type = 'passive') "
        "THEN RAISE EXCEPTION 'Remove passive provenance explicitly before downgrade'; "
        "END IF; END $$"
    )
    op.drop_constraint("ck_endpoint_sources_kind", "endpoint_sources")
    op.create_check_constraint(
        "ck_endpoint_sources_kind",
        "endpoint_sources",
        "(source_type = 'manual' AND source_identifier = 'manual' AND document_hash IS NULL "
        "AND source_location IS NULL AND document_title IS NULL AND document_version IS NULL) "
        "OR (source_type = 'openapi' AND document_hash IS NOT NULL "
        "AND document_hash ~ '^[0-9a-f]{64}$' AND source_identifier ~ '^[0-9a-f]{64}$' "
        "AND source_location IS NOT NULL AND source_location LIKE '#/paths/%')",
    )
    op.drop_table("discovery_candidates")
    op.drop_table("discovery_runs")
