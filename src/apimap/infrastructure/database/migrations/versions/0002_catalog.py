"""Create projects, targets, scope rules, and their audit trail."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.schema import SchemaItem

revision = "0002_catalog"
down_revision = "0001_workspace"
branch_labels = None
depends_on = None


def _lifecycle(table: str) -> tuple[SchemaItem, ...]:
    return (
        sa.Column("status", sa.String(8), nullable=False, server_default="active"),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column("archived_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "(status = 'active' AND archived_at IS NULL) OR "
            "(status = 'archived' AND archived_at IS NOT NULL)",
            name=f"ck_{table}_lifecycle",
        ),
    )


def upgrade() -> None:
    op.create_table(
        "projects",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("slug", sa.String(63), nullable=False),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("description", sa.String(2000), nullable=True),
        *_lifecycle("projects"),
        sa.UniqueConstraint("slug", name="uq_projects_slug"),
        sa.CheckConstraint("slug ~ '^[a-z0-9]+(-[a-z0-9]+)*$'", name="ck_projects_slug"),
        sa.CheckConstraint("length(btrim(name)) > 0", name="ck_projects_name"),
    )
    op.create_table(
        "targets",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("project_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("root_url", sa.String(2048), nullable=False),
        sa.Column("root_hostname", sa.String(253), nullable=False),
        sa.Column("description", sa.String(2000), nullable=True),
        sa.Column("include_subdomains", sa.Boolean(), nullable=False, server_default=sa.false()),
        *_lifecycle("targets"),
        sa.ForeignKeyConstraint(
            ["project_id"], ["projects.id"], name="fk_targets_project", ondelete="RESTRICT"
        ),
        sa.UniqueConstraint("project_id", "id", name="uq_targets_project_id"),
        sa.UniqueConstraint("project_id", "name", name="uq_targets_project_name"),
        sa.CheckConstraint("length(btrim(name)) > 0", name="ck_targets_name"),
    )
    op.create_index("ix_targets_project_status", "targets", ["project_id", "status"])
    op.create_table(
        "target_scope_rules",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("project_id", sa.Uuid(), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("effect", sa.String(7), nullable=False),
        sa.Column("category", sa.String(4), nullable=False),
        sa.Column("pattern", sa.String(1024), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column("description", sa.String(2000), nullable=True),
        sa.ForeignKeyConstraint(
            ["project_id", "target_id"],
            ["targets.project_id", "targets.id"],
            name="fk_scope_rules_target_project",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "project_id",
            "target_id",
            "effect",
            "category",
            "pattern",
            name="uq_scope_rules_pattern",
        ),
        sa.CheckConstraint("effect IN ('allow', 'exclude')", name="ck_scope_rules_effect"),
        sa.CheckConstraint("category IN ('host', 'path')", name="ck_scope_rules_category"),
        sa.CheckConstraint("length(pattern) > 0", name="ck_scope_rules_pattern"),
    )
    op.create_table(
        "audit_events",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("project_id", sa.Uuid(), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=True),
        sa.Column("rule_id", sa.Uuid(), nullable=True),
        sa.Column("action", sa.String(40), nullable=False),
        sa.Column("actor_uid", sa.BigInteger(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
    )
    op.create_index("ix_audit_events_project_created", "audit_events", ["project_id", "created_at"])


def downgrade() -> None:
    op.drop_table("audit_events")
    op.drop_table("target_scope_rules")
    op.drop_table("targets")
    op.drop_table("projects")
