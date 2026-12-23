"""Add project assessment profiles and scan execution history."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0007_assessment"
down_revision = "0006_authentication"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "assessment_profiles",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("project_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("description", sa.String(length=2000), nullable=True),
        sa.Column("configuration", postgresql.JSONB(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "jsonb_typeof(configuration) = 'object' AND "
            "octet_length(configuration::text) <= 131072",
            name="ck_assessment_profiles_configuration",
        ),
        sa.CheckConstraint("length(btrim(name)) > 0", name="ck_assessment_profiles_name"),
        sa.CheckConstraint("updated_at >= created_at", name="ck_assessment_profiles_timestamps"),
        sa.ForeignKeyConstraint(
            ["project_id"],
            ["projects.id"],
            name="fk_assessment_profiles_project",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("project_id", "id", name="uq_assessment_profiles_ownership"),
        sa.UniqueConstraint("project_id", "name", name="uq_assessment_profiles_name"),
    )
    op.create_table(
        "scans",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("project_id", sa.Uuid(), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("assessment_profile_id", sa.Uuid(), nullable=True),
        sa.Column("mode", sa.String(length=7), nullable=False),
        sa.Column("status", sa.String(length=11), nullable=False),
        sa.Column("configuration_snapshot", postgresql.JSONB(), nullable=False),
        sa.Column("authorization_context", postgresql.JSONB(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("error_code", sa.String(length=16), nullable=True),
        sa.CheckConstraint(
            "(status IN ('created','queued') AND started_at IS NULL AND completed_at IS NULL) OR "
            "(status = 'running' AND started_at IS NOT NULL AND completed_at IS NULL) OR "
            "(status = 'completed' AND started_at IS NOT NULL AND completed_at IS NOT NULL) OR "
            "(status IN ('failed','cancelled','interrupted') AND completed_at IS NOT NULL)",
            name="ck_scans_status",
        ),
        sa.CheckConstraint(
            "error_code IS NULL OR (status = 'failed' AND error_code IN "
            "('internal','policy','budget','prerequisite','transport'))",
            name="ck_scans_error",
        ),
        sa.CheckConstraint(
            "jsonb_typeof(authorization_context) = 'object' AND "
            "octet_length(authorization_context::text) <= 262144",
            name="ck_scans_authorization",
        ),
        sa.CheckConstraint(
            "jsonb_typeof(configuration_snapshot) = 'object' AND "
            "octet_length(configuration_snapshot::text) <= 524288",
            name="ck_scans_configuration",
        ),
        sa.CheckConstraint("mode IN ('passive','active')", name="ck_scans_mode"),
        sa.CheckConstraint(
            "started_at >= created_at AND completed_at >= coalesce(started_at, created_at)",
            name="ck_scans_timestamps",
        ),
        sa.ForeignKeyConstraint(
            ["project_id", "assessment_profile_id"],
            ["assessment_profiles.project_id", "assessment_profiles.id"],
            name="fk_scans_profile",
            ondelete="SET NULL (assessment_profile_id)",
        ),
        sa.ForeignKeyConstraint(
            ["project_id", "target_id"],
            ["targets.project_id", "targets.id"],
            name="fk_scans_target",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("project_id", "target_id", "id", name="uq_scans_ownership"),
    )
    op.create_index(
        "ix_scans_profile", "scans", ["project_id", "assessment_profile_id"], unique=False
    )
    op.create_index(
        "ix_scans_target_created",
        "scans",
        ["project_id", "target_id", "created_at", "id"],
        unique=False,
    )
    op.create_table(
        "scan_tasks",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("project_id", sa.Uuid(), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("scan_id", sa.Uuid(), nullable=False),
        sa.Column("endpoint_id", sa.Uuid(), nullable=True),
        sa.Column("kind", sa.String(length=8), nullable=False),
        sa.Column("module_id", sa.String(length=63), nullable=False),
        sa.Column("module_version", sa.String(length=20), nullable=False),
        sa.Column("task_key", sa.String(length=130), nullable=False),
        sa.Column("status", sa.String(length=9), nullable=False),
        sa.Column("attempt_count", sa.SmallInteger(), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("error_code", sa.String(length=16), nullable=True),
        sa.CheckConstraint(
            "(kind = 'target' AND endpoint_id IS NULL) OR "
            "(kind = 'endpoint' AND endpoint_id IS NOT NULL)",
            name="ck_scan_tasks_subject",
        ),
        sa.CheckConstraint(
            "(status = 'pending' AND attempt_count = 0 "
            "AND started_at IS NULL AND completed_at IS NULL) OR "
            "(status = 'running' AND attempt_count BETWEEN 1 AND 16 "
            "AND started_at IS NOT NULL AND completed_at IS NULL) OR "
            "(status IN ('completed','failed') AND attempt_count BETWEEN 1 AND 16 "
            "AND started_at IS NOT NULL AND completed_at IS NOT NULL) OR "
            "(status = 'skipped' AND completed_at IS NOT NULL AND "
            "((attempt_count = 0 AND started_at IS NULL) OR "
            "(attempt_count BETWEEN 1 AND 16 AND started_at IS NOT NULL)))",
            name="ck_scan_tasks_status",
        ),
        sa.CheckConstraint(
            "error_code IS NULL OR (status = 'failed' AND error_code IN "
            "('internal','policy','budget','prerequisite','transport'))",
            name="ck_scan_tasks_error",
        ),
        sa.CheckConstraint(
            "module_id ~ '^[a-z0-9]+(-[a-z0-9]+)*$' AND "
            "module_version ~ '^(0|[1-9][0-9]{0,5})([.](0|[1-9][0-9]{0,5})){2}$'",
            name="ck_scan_tasks_module",
        ),
        sa.CheckConstraint(
            "task_key = module_id || '@' || module_version || ':' || "
            "coalesce('endpoint:' || endpoint_id::text, 'target')",
            name="ck_scan_tasks_key",
        ),
        sa.CheckConstraint("completed_at >= started_at", name="ck_scan_tasks_timestamps"),
        sa.ForeignKeyConstraint(
            ["project_id", "target_id", "endpoint_id"],
            ["endpoints.project_id", "endpoints.target_id", "endpoints.id"],
            name="fk_scan_tasks_endpoint",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["project_id", "target_id", "scan_id"],
            ["scans.project_id", "scans.target_id", "scans.id"],
            name="fk_scan_tasks_scan",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "project_id",
            "target_id",
            "scan_id",
            "id",
            "module_id",
            "module_version",
            name="uq_scan_tasks_ownership",
        ),
        sa.UniqueConstraint("scan_id", "task_key", name="uq_scan_tasks_key"),
    )
    op.create_index(
        "ix_scan_tasks_endpoint",
        "scan_tasks",
        ["project_id", "target_id", "endpoint_id"],
        unique=False,
    )
    op.create_index(
        "ix_scan_tasks_scan_status", "scan_tasks", ["scan_id", "status", "task_key"], unique=False
    )
    op.create_table(
        "check_executions",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("project_id", sa.Uuid(), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("scan_id", sa.Uuid(), nullable=False),
        sa.Column("scan_task_id", sa.Uuid(), nullable=False),
        sa.Column("module_id", sa.String(length=63), nullable=False),
        sa.Column("module_version", sa.String(length=20), nullable=False),
        sa.Column("check_key", sa.String(length=63), nullable=False),
        sa.Column("status", sa.String(length=12), nullable=False),
        sa.Column("result", postgresql.JSONB(), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "check_key ~ '^[a-z0-9]+(-[a-z0-9]+)*$'", name="ck_check_executions_key"
        ),
        sa.CheckConstraint(
            "CASE WHEN jsonb_typeof(result) = 'object' THEN "
            "octet_length(result::text) <= 1024 AND "
            "result - ARRAY['reason','severity','confidence','http_status'] = '{}'::jsonb AND "
            "coalesce(result->>'reason' IN ('expectation-met','expectation-unmet',"
            "'insufficient-data','prerequisite-unmet','policy-denied','budget-exhausted',"
            "'transport-error','internal-error'), false) AND "
            "(result->>'http_status' IS NULL OR (jsonb_typeof(result->'http_status') = 'number' "
            "AND result->>'http_status' ~ '^[1-5][0-9]{2}$')) AND "
            "(CASE WHEN status = 'finding' THEN "
            "coalesce(result->>'severity' IN ('informational','low','medium','high','critical') "
            "AND result->>'confidence' IN ('low','medium','high'), false) "
            "ELSE result->>'severity' IS NULL AND result->>'confidence' IS NULL END) "
            "ELSE false END",
            name="ck_check_executions_result",
        ),
        sa.CheckConstraint(
            "status IN ('passed','finding','inconclusive','skipped','error')",
            name="ck_check_executions_status",
        ),
        sa.CheckConstraint("completed_at >= started_at", name="ck_check_executions_timestamps"),
        sa.ForeignKeyConstraint(
            ["project_id", "target_id", "scan_id", "scan_task_id", "module_id", "module_version"],
            [
                "scan_tasks.project_id",
                "scan_tasks.target_id",
                "scan_tasks.scan_id",
                "scan_tasks.id",
                "scan_tasks.module_id",
                "scan_tasks.module_version",
            ],
            name="fk_check_executions_task",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("scan_task_id", "check_key", name="uq_check_executions_key"),
    )
    op.create_index(
        "ix_check_executions_scan_status", "check_executions", ["scan_id", "status"], unique=False
    )
    op.execute("""
        CREATE FUNCTION protect_scan_snapshot() RETURNS trigger LANGUAGE plpgsql AS $$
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
    op.execute("""
        CREATE TRIGGER protect_scan_snapshot BEFORE UPDATE ON scans
        FOR EACH ROW EXECUTE FUNCTION protect_scan_snapshot()
    """)


def downgrade() -> None:
    op.execute("""
        LOCK TABLE assessment_profiles, scans, scan_tasks, check_executions
        IN ACCESS EXCLUSIVE MODE
    """)
    op.execute("""
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM assessment_profiles) OR EXISTS (SELECT 1 FROM scans)
                OR EXISTS (SELECT 1 FROM scan_tasks) OR EXISTS (SELECT 1 FROM check_executions)
            THEN
                RAISE EXCEPTION 'Remove assessment data explicitly before downgrade';
            END IF;
        END $$
    """)
    op.drop_table("check_executions")
    op.drop_table("scan_tasks")
    op.drop_table("scans")
    op.execute("DROP FUNCTION protect_scan_snapshot()")
    op.drop_table("assessment_profiles")
