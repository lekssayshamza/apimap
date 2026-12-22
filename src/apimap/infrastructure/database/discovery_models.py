"""Discovery ownership and bounded projected results."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    String,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from apimap.infrastructure.database.catalog_models import CatalogBase


class DiscoveryRunRow(CatalogBase):
    __tablename__ = "discovery_runs"
    __table_args__ = (
        ForeignKeyConstraint(
            ("project_id", "target_id"), ("targets.project_id", "targets.id"), ondelete="CASCADE"
        ),
        UniqueConstraint("project_id", "target_id", "id", name="uq_discovery_run_owner"),
        CheckConstraint(
            "status IN ('PENDING','RUNNING','COMPLETED','PARTIAL','FAILED','CANCELLED')",
            name="ck_discovery_status",
        ),
    )
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    project_id: Mapped[UUID] = mapped_column(Uuid)
    target_id: Mapped[UUID] = mapped_column(Uuid)
    status: Mapped[str] = mapped_column(String(10))
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    details: Mapped[dict[str, object]] = mapped_column(JSONB)


class DiscoveryCandidateRow(CatalogBase):
    __tablename__ = "discovery_candidates"
    __table_args__ = (
        ForeignKeyConstraint(
            ("project_id", "target_id", "run_id"),
            ("discovery_runs.project_id", "discovery_runs.target_id", "discovery_runs.id"),
            ondelete="CASCADE",
        ),
        UniqueConstraint(
            "run_id",
            "url",
            "method",
            name="uq_discovery_candidate",
            postgresql_nulls_not_distinct=True,
        ),
        CheckConstraint("review_status = 'pending'", name="ck_discovery_candidate_review"),
    )
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    project_id: Mapped[UUID] = mapped_column(Uuid)
    target_id: Mapped[UUID] = mapped_column(Uuid)
    run_id: Mapped[UUID] = mapped_column(Uuid)
    url: Mapped[str] = mapped_column(String(2048))
    method: Mapped[str | None] = mapped_column(String(7))
    review_status: Mapped[str] = mapped_column(String(8), default="pending")
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    details: Mapped[dict[str, object]] = mapped_column(JSONB)
