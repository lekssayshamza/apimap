"""Execution leases, durable request accounting, and explicit recovery."""

import sqlalchemy as sa
from alembic import op

revision = "0008_execution"
down_revision = "0007_assessment"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "scan_executions",
        sa.Column("scan_id", sa.Uuid(), nullable=False),
        sa.Column("project_id", sa.Uuid(), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("owner_token", sa.Uuid(), nullable=True),
        sa.Column("acquired_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("heartbeat_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("authorization_expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cancel_requested_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("requests_used", sa.SmallInteger(), server_default="0", nullable=False),
        sa.CheckConstraint(
            "(owner_token IS NULL AND acquired_at IS NULL AND heartbeat_at IS NULL AND "
            "expires_at IS NULL) OR (owner_token IS NOT NULL AND acquired_at IS NOT "
            "NULL AND heartbeat_at IS NOT NULL AND expires_at IS NOT NULL "
            "AND heartbeat_at >= acquired_at AND expires_at > heartbeat_at)",
            name="ck_execution_lease",
        ),
        sa.CheckConstraint("requests_used BETWEEN 0 AND 10000", name="ck_execution_requests"),
        sa.ForeignKeyConstraint(
            ["project_id", "target_id", "scan_id"],
            ["scans.project_id", "scans.target_id", "scans.id"],
            name="fk_scan_executions_scan",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("scan_id"),
    )
    op.create_index("ix_scan_executions_expiry", "scan_executions", ["expires_at"], unique=False)
    op.add_column(
        "scan_tasks",
        sa.Column("requests_used", sa.SmallInteger(), server_default="0", nullable=False),
    )
    op.create_check_constraint(
        "ck_task_requests", "scan_tasks", "requests_used BETWEEN 0 AND 10000"
    )
    op.drop_constraint("ck_scan_tasks_status", "scan_tasks", type_="check")
    op.create_check_constraint(
        "ck_scan_tasks_status",
        "scan_tasks",
        "(status = 'pending' AND attempt_count BETWEEN 0 AND 15 AND completed_at IS"
        " NULL AND ((attempt_count = 0 AND started_at IS NULL) OR (attempt_count > "
        "0 AND started_at IS NOT NULL))) OR (status = 'running' AND attempt_count "
        "BETWEEN 1 AND 16 AND started_at IS NOT NULL AND completed_at IS NULL) OR "
        "(status IN ('completed','failed') AND attempt_count BETWEEN 1 AND 16 AND "
        "started_at IS NOT NULL AND completed_at IS NOT NULL) OR (status = "
        "'skipped' AND completed_at IS NOT NULL AND ((attempt_count = 0 AND "
        "started_at IS NULL) OR (attempt_count BETWEEN 1 AND 16 AND started_at IS "
        "NOT NULL)))",
    )
    op.execute("""
        CREATE OR REPLACE FUNCTION protect_scan_snapshot() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF ROW(NEW.configuration_snapshot, NEW.authorization_context, NEW.mode,
                   NEW.project_id, NEW.target_id, NEW.id, NEW.created_at)
               IS DISTINCT FROM
               ROW(OLD.configuration_snapshot, OLD.authorization_context, OLD.mode,
                   OLD.project_id, OLD.target_id, OLD.id, OLD.created_at)
               OR (NEW.assessment_profile_id IS NOT NULL AND
                   NEW.assessment_profile_id IS DISTINCT FROM OLD.assessment_profile_id)
            THEN
                RAISE EXCEPTION 'Assessment scan snapshots are immutable' USING ERRCODE = '23514';
            END IF;
            IF OLD.status IN ('completed', 'failed', 'cancelled')
               AND ROW(NEW.status, NEW.started_at, NEW.completed_at, NEW.error_code)
                   IS DISTINCT FROM
                   ROW(OLD.status, OLD.started_at, OLD.completed_at, OLD.error_code)
            THEN
                RAISE EXCEPTION 'Terminal assessment scans are immutable' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$
    """)


def downgrade() -> None:
    op.execute("LOCK TABLE scan_executions, scan_tasks IN ACCESS EXCLUSIVE MODE")
    op.execute("""
        DO $$ BEGIN IF EXISTS (SELECT 1 FROM scan_executions) OR EXISTS
        (SELECT 1 FROM scan_tasks WHERE requests_used > 0
         OR (status = 'pending' AND attempt_count > 0))
        THEN RAISE EXCEPTION 'Remove execution history explicitly before downgrade';
        END IF; END $$
    """)
    op.drop_table("scan_executions")
    op.drop_constraint("ck_task_requests", "scan_tasks", type_="check")
    op.drop_column("scan_tasks", "requests_used")
    op.drop_constraint("ck_scan_tasks_status", "scan_tasks", type_="check")
    op.create_check_constraint(
        "ck_scan_tasks_status",
        "scan_tasks",
        "(status = 'pending' AND attempt_count = 0 AND started_at IS NULL AND "
        "completed_at IS NULL) OR "
        "(status = 'running' AND attempt_count BETWEEN 1 AND 16 AND started_at IS "
        "NOT NULL AND completed_at IS NULL) OR "
        "(status IN ('completed','failed') AND attempt_count BETWEEN 1 AND 16 AND "
        "started_at IS NOT NULL AND completed_at IS NOT NULL) OR "
        "(status = 'skipped' AND completed_at IS NOT NULL AND ((attempt_count = 0 "
        "AND started_at IS NULL) OR "
        "(attempt_count BETWEEN 1 AND 16 AND started_at IS NOT NULL)))",
    )
    op.execute("""
        CREATE OR REPLACE FUNCTION protect_scan_snapshot() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF ROW(NEW.configuration_snapshot, NEW.authorization_context, NEW.mode,
                   NEW.project_id, NEW.target_id, NEW.id, NEW.created_at)
               IS DISTINCT FROM
               ROW(OLD.configuration_snapshot, OLD.authorization_context, OLD.mode,
                   OLD.project_id, OLD.target_id, OLD.id, OLD.created_at)
               OR (NEW.assessment_profile_id IS NOT NULL AND
                   NEW.assessment_profile_id IS DISTINCT FROM OLD.assessment_profile_id)
            THEN
                RAISE EXCEPTION 'Assessment scan snapshots are immutable' USING ERRCODE = '23514';
            END IF;
            IF OLD.status IN ('completed', 'failed', 'cancelled', 'interrupted')
               AND ROW(NEW.status, NEW.started_at, NEW.completed_at, NEW.error_code)
                   IS DISTINCT FROM
                   ROW(OLD.status, OLD.started_at, OLD.completed_at, OLD.error_code)
            THEN
                RAISE EXCEPTION 'Terminal assessment scans are immutable' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$
    """)
