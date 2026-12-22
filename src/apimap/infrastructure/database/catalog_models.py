"""Persistence models for projects, targets, scope rules, and audit events."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    String,
    UniqueConstraint,
    Uuid,
    false,
    func,
    true,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class CatalogBase(DeclarativeBase):
    """Metadata for the current persisted catalog."""


class Lifecycle:
    status: Mapped[str] = mapped_column(String(8), server_default="active")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    archived_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ProjectRow(Lifecycle, CatalogBase):
    __tablename__ = "projects"
    __table_args__ = (
        UniqueConstraint("slug", name="uq_projects_slug"),
        CheckConstraint("slug ~ '^[a-z0-9]+(-[a-z0-9]+)*$'", name="ck_projects_slug"),
        CheckConstraint("length(btrim(name)) > 0", name="ck_projects_name"),
        CheckConstraint(
            "(status = 'active' AND archived_at IS NULL) OR "
            "(status = 'archived' AND archived_at IS NOT NULL)",
            name="ck_projects_lifecycle",
        ),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    slug: Mapped[str] = mapped_column(String(63))
    name: Mapped[str] = mapped_column(String(120))
    description: Mapped[str | None] = mapped_column(String(2000))


class TargetRow(Lifecycle, CatalogBase):
    __tablename__ = "targets"
    __table_args__ = (
        UniqueConstraint("project_id", "id", name="uq_targets_project_id"),
        UniqueConstraint("project_id", "name", name="uq_targets_project_name"),
        CheckConstraint("length(btrim(name)) > 0", name="ck_targets_name"),
        CheckConstraint(
            "(status = 'active' AND archived_at IS NULL) OR "
            "(status = 'archived' AND archived_at IS NOT NULL)",
            name="ck_targets_lifecycle",
        ),
        Index("ix_targets_project_status", "project_id", "status"),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    project_id: Mapped[UUID] = mapped_column(
        ForeignKey("projects.id", name="fk_targets_project", ondelete="RESTRICT")
    )
    name: Mapped[str] = mapped_column(String(120))
    root_url: Mapped[str] = mapped_column(String(2048))
    root_hostname: Mapped[str] = mapped_column(String(253))
    description: Mapped[str | None] = mapped_column(String(2000))
    include_subdomains: Mapped[bool] = mapped_column(Boolean, server_default=false())
    allow_private_networks: Mapped[bool] = mapped_column(Boolean, server_default=false())
    allow_loopback: Mapped[bool] = mapped_column(Boolean, server_default=false())


class ScopeRuleRow(CatalogBase):
    __tablename__ = "target_scope_rules"
    __table_args__ = (
        ForeignKeyConstraint(
            ("project_id", "target_id"),
            ("targets.project_id", "targets.id"),
            name="fk_scope_rules_target_project",
            ondelete="RESTRICT",
        ),
        UniqueConstraint(
            "project_id",
            "target_id",
            "effect",
            "category",
            "pattern",
            name="uq_scope_rules_pattern",
        ),
        CheckConstraint("effect IN ('allow', 'exclude')", name="ck_scope_rules_effect"),
        CheckConstraint("category IN ('host', 'path')", name="ck_scope_rules_category"),
        CheckConstraint("length(pattern) > 0", name="ck_scope_rules_pattern"),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    project_id: Mapped[UUID] = mapped_column(Uuid)
    target_id: Mapped[UUID] = mapped_column(Uuid)
    effect: Mapped[str] = mapped_column(String(7))
    category: Mapped[str] = mapped_column(String(4))
    pattern: Mapped[str] = mapped_column(String(1024))
    enabled: Mapped[bool] = mapped_column(Boolean, server_default=true())
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    description: Mapped[str | None] = mapped_column(String(2000))


class AuditEventRow(CatalogBase):
    __tablename__ = "audit_events"
    __table_args__ = (Index("ix_audit_events_project_created", "project_id", "created_at"),)

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    project_id: Mapped[UUID] = mapped_column(Uuid)
    target_id: Mapped[UUID | None] = mapped_column(Uuid)
    rule_id: Mapped[UUID | None] = mapped_column(Uuid)
    endpoint_id: Mapped[UUID | None] = mapped_column(Uuid)
    profile_id: Mapped[UUID | None] = mapped_column(Uuid)
    action: Mapped[str] = mapped_column(String(40))
    actor_uid: Mapped[int] = mapped_column(BigInteger)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
