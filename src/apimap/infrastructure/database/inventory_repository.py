"""Transactional endpoint inventory and batched provenance reconciliation."""

from collections import defaultdict
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from os import getuid
from uuid import UUID, uuid4

from sqlalchemy import func, select, tuple_, update

from apimap.domain.catalog import Target
from apimap.domain.endpoints import (
    Endpoint,
    EndpointKey,
    EndpointSource,
    Operation,
    OperationMetadata,
    Registration,
    ReviewStatus,
    SourceRecord,
    SourceType,
)
from apimap.infrastructure.database.catalog_models import TargetRow
from apimap.infrastructure.database.catalog_repository import CatalogRepository, catalog_session
from apimap.infrastructure.database.inventory_models import EndpointRow, EndpointSourceRow
from apimap.infrastructure.database.session import DatabaseOptions
from apimap.shared.exceptions import DatabaseError


@dataclass(frozen=True)
class InventoryEntry:
    endpoint: Endpoint
    target_name: str
    source_count: int


@dataclass(frozen=True)
class RegistrationResult:
    endpoint_ids: tuple[UUID, ...]
    created: int
    deduplicated: int
    sources_created: int
    sources_updated: int


def _endpoint(row: EndpointRow) -> Endpoint:
    try:
        key = EndpointKey.normalize(row.method, row.path)
        if (key.method, key.path) != (row.method, row.path):
            raise ValueError("Endpoint identity is not canonical.")
        op = Operation(
            key,
            row.summary,
            row.operation_id,
            OperationMetadata.model_validate(row.operation_metadata),
        )
        status = ReviewStatus(row.review_status)
    except ValueError:
        raise DatabaseError("An endpoint has invalid stored inventory metadata.") from None
    return Endpoint(
        row.id,
        row.project_id,
        row.target_id,
        op,
        status,
        row.review_note,
        row.reviewed_at.astimezone(UTC) if row.reviewed_at is not None else None,
        row.reviewed_by,
        row.created_at.astimezone(UTC),
        row.updated_at.astimezone(UTC),
    )


def _source(row: EndpointSourceRow) -> EndpointSource:
    return EndpointSource(
        row.id,
        SourceRecord(
            SourceType(row.source_type),
            row.source_identifier,
            row.source_location,
            row.document_hash,
            row.document_title,
            row.document_version,
        ),
        row.first_seen_at.astimezone(UTC),
        row.last_seen_at.astimezone(UTC),
    )


@asynccontextmanager
async def inventory_transaction(options: DatabaseOptions) -> AsyncIterator["InventoryRepository"]:
    async with catalog_session(options) as session:
        yield InventoryRepository(session)


class InventoryRepository(CatalogRepository):
    """Share project locks and audit writes with the catalog in the same session."""

    async def register(
        self, target: Target, registrations: tuple[Registration, ...]
    ) -> RegistrationResult:
        if not registrations:
            return RegistrationResult((), 0, 0, 0, 0)
        keys = [
            (entry.operation.key.method.value, entry.operation.key.path) for entry in registrations
        ]
        existing = await self._session.scalars(
            select(EndpointRow).where(
                EndpointRow.project_id == target.project_id,
                EndpointRow.target_id == target.id,
                tuple_(EndpointRow.method, EndpointRow.path).in_(keys),
            )
        )
        rows = {(row.method, row.path): row for row in existing}
        now = datetime.now(UTC)
        new_endpoints = []
        for key in keys:
            if key not in rows:
                row = EndpointRow(
                    id=uuid4(),
                    project_id=target.project_id,
                    target_id=target.id,
                    method=key[0],
                    path=key[1],
                    review_status=ReviewStatus.PENDING,
                    created_at=now,
                    updated_at=now,
                    operation_metadata={},
                )
                rows[key] = row
                new_endpoints.append(row)
        self._session.add_all(new_endpoints)
        # Insert parents before sources, whose foreign key is an immediate composite constraint.
        await self._session.flush()

        ids = tuple(rows[key].id for key in keys)
        source_keys = [
            (endpoint_id, source.kind.value, source.identifier)
            for endpoint_id, registration in zip(ids, registrations, strict=True)
            for source in registration.sources
        ]
        stored = await self._session.scalars(
            select(EndpointSourceRow).where(
                EndpointSourceRow.project_id == target.project_id,
                EndpointSourceRow.target_id == target.id,
                tuple_(
                    EndpointSourceRow.endpoint_id,
                    EndpointSourceRow.source_type,
                    EndpointSourceRow.source_identifier,
                ).in_(source_keys),
            )
        )
        known = {
            (source.endpoint_id, source.source_type, source.source_identifier): source
            for source in stored
        }
        created_sources = updated_sources = 0
        for key, registration in zip(keys, registrations, strict=True):
            row = rows[key]
            novel = False
            for source in registration.sources:
                identity = (row.id, source.kind.value, source.identifier)
                previous = known.get(identity)
                if previous is None:
                    previous = EndpointSourceRow(
                        id=uuid4(),
                        project_id=target.project_id,
                        target_id=target.id,
                        endpoint_id=row.id,
                        source_type=source.kind,
                        source_identifier=source.identifier,
                        source_location=source.location,
                        document_hash=source.document_hash,
                        document_title=source.document_title,
                        document_version=source.document_version,
                        first_seen_at=now,
                        last_seen_at=now,
                    )
                    known[identity] = previous
                    self._session.add(previous)
                    created_sources += 1
                    novel = True
                else:
                    previous.last_seen_at = max(previous.last_seen_at, now)
                    updated_sources += 1
            self._reconcile(row, registration.operation, novel=novel, now=now)

        for row in new_endpoints:
            self.audit("endpoint.registered", target.project_id, target.id, endpoint_id=row.id)
        return RegistrationResult(
            ids,
            len(new_endpoints),
            len(registrations) - len(new_endpoints),
            created_sources,
            updated_sources,
        )

    @staticmethod
    def _reconcile(row: EndpointRow, operation: Operation, *, novel: bool, now: datetime) -> None:
        if row.summary is None and operation.summary is not None:
            row.summary = operation.summary
            row.updated_at = max(row.updated_at, now)
        if row.operation_id is None and operation.operation_id is not None:
            row.operation_id = operation.operation_id
            row.updated_at = max(row.updated_at, now)
        if novel and operation.metadata is not None:
            data = operation.metadata.model_dump(mode="json")
            if data != row.operation_metadata:
                row.operation_metadata = data
                row.updated_at = max(row.updated_at, now)

    async def entries(
        self,
        project_id: UUID,
        *,
        target_id: UUID | None = None,
        status: ReviewStatus | None = None,
        endpoint_id: UUID | None = None,
    ) -> list[InventoryEntry]:
        source_count = (
            select(func.count(EndpointSourceRow.id))
            .where(
                EndpointSourceRow.project_id == EndpointRow.project_id,
                EndpointSourceRow.target_id == EndpointRow.target_id,
                EndpointSourceRow.endpoint_id == EndpointRow.id,
            )
            .correlate(EndpointRow)
            .scalar_subquery()
        )
        query = (
            select(EndpointRow, TargetRow.name, source_count)
            .join(
                TargetRow,
                (TargetRow.id == EndpointRow.target_id)
                & (TargetRow.project_id == EndpointRow.project_id),
            )
            .where(EndpointRow.project_id == project_id)
        )
        if target_id is not None:
            query = query.where(EndpointRow.target_id == target_id)
        if status is not None:
            query = query.where(EndpointRow.review_status == status)
        if endpoint_id is not None:
            query = query.where(EndpointRow.id == endpoint_id)
        rows = await self._session.execute(
            query.order_by(
                TargetRow.name,
                EndpointRow.path,
                EndpointRow.method,
            )
        )
        return [InventoryEntry(_endpoint(row), name, count) for row, name, count in rows]

    async def sources(
        self,
        project_id: UUID,
        endpoint_id: UUID | None = None,
        *,
        target_id: UUID | None = None,
        status: ReviewStatus | None = None,
    ) -> dict[UUID, list[EndpointSource]]:
        query = (
            select(EndpointSourceRow)
            .join(
                EndpointRow,
                (EndpointRow.id == EndpointSourceRow.endpoint_id)
                & (EndpointRow.target_id == EndpointSourceRow.target_id)
                & (EndpointRow.project_id == EndpointSourceRow.project_id),
            )
            .where(EndpointSourceRow.project_id == project_id)
        )
        if endpoint_id is not None:
            query = query.where(EndpointSourceRow.endpoint_id == endpoint_id)
        if target_id is not None:
            query = query.where(EndpointSourceRow.target_id == target_id)
        if status is not None:
            query = query.where(EndpointRow.review_status == status)
        sources: dict[UUID, list[EndpointSource]] = defaultdict(list)
        for row in await self._session.scalars(
            query.order_by(EndpointSourceRow.first_seen_at, EndpointSourceRow.source_identifier)
        ):
            sources[row.endpoint_id].append(_source(row))
        return sources

    async def review(self, endpoint: Endpoint, status: ReviewStatus, note: str | None) -> Endpoint:
        now = datetime.now(UTC)
        statement = (
            update(EndpointRow)
            .where(
                EndpointRow.project_id == endpoint.project_id,
                EndpointRow.target_id == endpoint.target_id,
                EndpointRow.id == endpoint.id,
            )
            .values(
                review_status=status,
                review_note=note,
                reviewed_at=now,
                reviewed_by=getuid(),
                updated_at=max(endpoint.updated_at, now),
            )
            .returning(EndpointRow)
        )
        updated = _endpoint((await self._session.scalars(statement)).one())
        self.audit(
            f"endpoint.{status}",
            endpoint.project_id,
            endpoint.target_id,
            endpoint_id=endpoint.id,
        )
        return updated
