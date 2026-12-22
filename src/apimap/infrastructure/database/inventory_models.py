"""Endpoint inventory and provenance persistence models."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Index,
    String,
    UniqueConstraint,
    Uuid,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from apimap.infrastructure.database.catalog_models import CatalogBase


class EndpointRow(CatalogBase):
    __tablename__ = "endpoints"
    __table_args__ = (
        ForeignKeyConstraint(
            ("project_id", "target_id"),
            ("targets.project_id", "targets.id"),
            name="fk_endpoints_target_project",
            ondelete="RESTRICT",
        ),
        UniqueConstraint("target_id", "method", "path", name="uq_endpoints_target_route"),
        UniqueConstraint("project_id", "target_id", "id", name="uq_endpoints_ownership"),
        CheckConstraint(
            "method IN ('GET','HEAD','POST','PUT','DELETE','CONNECT','OPTIONS','TRACE','PATCH')",
            name="ck_endpoints_method",
        ),
        CheckConstraint("path LIKE '/%'", name="ck_endpoints_absolute_path"),
        CheckConstraint(
            "jsonb_typeof(operation_metadata) = 'object'", name="ck_endpoints_metadata"
        ),
        CheckConstraint(
            "(review_status = 'pending' AND reviewed_at IS NULL AND reviewed_by IS NULL "
            "AND review_note IS NULL) OR (review_status IN ('approved','rejected') "
            "AND reviewed_at IS NOT NULL AND reviewed_by IS NOT NULL)",
            name="ck_endpoints_review",
        ),
        Index("ix_endpoints_project_status", "project_id", "review_status"),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    project_id: Mapped[UUID] = mapped_column(Uuid)
    target_id: Mapped[UUID] = mapped_column(Uuid)
    method: Mapped[str] = mapped_column(String(7))
    path: Mapped[str] = mapped_column(String(2048))
    summary: Mapped[str | None] = mapped_column(String(512))
    operation_id: Mapped[str | None] = mapped_column(String(256))
    operation_metadata: Mapped[dict[str, object]] = mapped_column(
        JSONB, server_default=text("'{}'::jsonb")
    )
    review_status: Mapped[str] = mapped_column(String(8), server_default="pending")
    review_note: Mapped[str | None] = mapped_column(String(2000))
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    reviewed_by: Mapped[int | None] = mapped_column(BigInteger)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class EndpointSourceRow(CatalogBase):
    __tablename__ = "endpoint_sources"
    __table_args__ = (
        ForeignKeyConstraint(
            ("project_id", "target_id", "endpoint_id"),
            ("endpoints.project_id", "endpoints.target_id", "endpoints.id"),
            name="fk_endpoint_sources_ownership",
            ondelete="RESTRICT",
        ),
        UniqueConstraint(
            "endpoint_id",
            "source_type",
            "source_identifier",
            name="uq_endpoint_sources_identity",
        ),
        CheckConstraint(
            "(source_type = 'manual' AND source_identifier = 'manual' AND document_hash IS NULL "
            "AND source_location IS NULL AND document_title IS NULL AND document_version IS NULL) "
            "OR (source_type = 'openapi' AND document_hash IS NOT NULL "
            "AND document_hash ~ '^[0-9a-f]{64}$' AND source_identifier ~ '^[0-9a-f]{64}$' "
            "AND source_location IS NOT NULL AND source_location LIKE '#/paths/%') "
            "OR (source_type = 'passive' AND source_identifier ~ '^[0-9a-f]{64}$' "
            "AND source_location IS NOT NULL AND document_hash IS NULL "
            "AND document_title IS NULL AND document_version IS NULL)",
            name="ck_endpoint_sources_kind",
        ),
        CheckConstraint("last_seen_at >= first_seen_at", name="ck_endpoint_sources_seen"),
        Index("ix_endpoint_sources_ownership", "project_id", "target_id", "endpoint_id"),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    project_id: Mapped[UUID] = mapped_column(Uuid)
    target_id: Mapped[UUID] = mapped_column(Uuid)
    endpoint_id: Mapped[UUID] = mapped_column(Uuid)
    source_type: Mapped[str] = mapped_column(String(7))
    source_identifier: Mapped[str] = mapped_column(String(64))
    source_location: Mapped[str | None] = mapped_column(String(8192))
    document_hash: Mapped[str | None] = mapped_column(String(64))
    document_title: Mapped[str | None] = mapped_column(String(256))
    document_version: Mapped[str | None] = mapped_column(String(128))
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
