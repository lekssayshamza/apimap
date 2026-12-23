"""Discovery transactions reuse catalog locks and inventory reconciliation."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from uuid import UUID, uuid4

from sqlalchemy import select

from apimap.domain.catalog import Target
from apimap.domain.discovery import Candidate, DiscoveryLimits, DiscoveryMethod, RunStatus
from apimap.infrastructure.database.catalog_repository import catalog_session
from apimap.infrastructure.database.discovery_models import DiscoveryCandidateRow, DiscoveryRunRow
from apimap.infrastructure.database.inventory_repository import InventoryRepository
from apimap.infrastructure.database.session import DatabaseOptions
from apimap.shared.exceptions import InputError


@asynccontextmanager
async def discovery_transaction(options: DatabaseOptions) -> AsyncIterator["DiscoveryRepository"]:
    async with catalog_session(options) as session:
        yield DiscoveryRepository(session)


class DiscoveryRepository(InventoryRepository):
    async def create_run(
        self, target: Target, methods: tuple[DiscoveryMethod, ...], limits: DiscoveryLimits
    ) -> UUID:
        identifier = uuid4()
        self._session.add(
            DiscoveryRunRow(
                id=identifier,
                project_id=target.project_id,
                target_id=target.id,
                status=RunStatus.PENDING,
                started_at=datetime.now(UTC),
                details={"methods": list(methods), "limits": limits.model_dump(mode="json")},
            )
        )
        self.audit("discovery.created", target.project_id, target.id)
        return identifier

    async def run(self, project_id: UUID, identifier: UUID) -> DiscoveryRunRow | None:
        return await self._session.scalar(
            select(DiscoveryRunRow)
            .where(DiscoveryRunRow.project_id == project_id, DiscoveryRunRow.id == identifier)
            .with_for_update()
        )

    async def executable_run(
        self, project_id: UUID, identifier: UUID, *, pending: bool = False
    ) -> DiscoveryRunRow:
        row = await self.run(project_id, identifier)
        expected = RunStatus.PENDING if pending else RunStatus.RUNNING
        if row is None or row.status != expected:
            raise InputError("The discovery run is no longer executable.")
        return row

    async def runs(self, project_id: UUID) -> list[dict[str, object]]:
        rows = await self._session.scalars(
            select(DiscoveryRunRow)
            .where(DiscoveryRunRow.project_id == project_id)
            .order_by(DiscoveryRunRow.started_at.desc())
            .limit(100)
        )
        return [self.run_data(row) for row in rows]

    @staticmethod
    def run_data(row: DiscoveryRunRow) -> dict[str, object]:
        return {
            "id": str(row.id),
            "target_id": str(row.target_id),
            "status": row.status,
            "started_at": row.started_at.isoformat(),
            "finished_at": row.finished_at.isoformat() if row.finished_at else None,
            **row.details,
        }

    async def save_candidates(
        self, run: DiscoveryRunRow, candidates: tuple[Candidate, ...]
    ) -> None:
        if run.status != RunStatus.RUNNING:
            raise InputError("Candidate progress requires a running discovery run.")
        if not candidates:
            return
        now = datetime.now(UTC)
        stored = await self._session.scalars(
            select(DiscoveryCandidateRow).where(
                DiscoveryCandidateRow.project_id == run.project_id,
                DiscoveryCandidateRow.target_id == run.target_id,
                DiscoveryCandidateRow.run_id == run.id,
                DiscoveryCandidateRow.url.in_([candidate.url for candidate in candidates]),
            )
        )
        existing = {(row.url, row.method): row for row in stored}
        for candidate in candidates:
            previous = existing.get((candidate.url, candidate.method))
            if previous is not None:
                details = candidate.model_dump(mode="json")
                if previous.details != details:
                    previous.last_seen_at = now
                    previous.details = details
                continue
            self._session.add(
                DiscoveryCandidateRow(
                    id=uuid4(),
                    project_id=run.project_id,
                    target_id=run.target_id,
                    run_id=run.id,
                    url=candidate.url,
                    method=candidate.method,
                    first_seen_at=now,
                    last_seen_at=now,
                    details=candidate.model_dump(mode="json"),
                )
            )

    async def candidates(
        self, project_id: UUID, *, run_id: UUID | None = None, candidate_id: UUID | None = None
    ) -> list[dict[str, object]]:
        query = select(DiscoveryCandidateRow).where(DiscoveryCandidateRow.project_id == project_id)
        if run_id:
            query = query.where(DiscoveryCandidateRow.run_id == run_id)
        if candidate_id:
            query = query.where(DiscoveryCandidateRow.id == candidate_id)
        rows = await self._session.scalars(query.order_by(DiscoveryCandidateRow.url))
        return [
            {
                **row.details,
                "id": str(row.id),
                "run_id": str(row.run_id),
                "review_status": row.review_status,
                "first_seen_at": row.first_seen_at.isoformat(),
                "last_seen_at": row.last_seen_at.isoformat(),
            }
            for row in rows
        ]
