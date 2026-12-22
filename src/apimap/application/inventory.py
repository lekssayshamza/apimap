"""Register, import, review, and read a workspace project's endpoint inventory."""

from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

from apimap.application.catalog import CatalogSelection
from apimap.domain.catalog import Project, Status
from apimap.domain.endpoints import (
    EndpointKey,
    EndpointSource,
    Operation,
    Registration,
    ReviewStatus,
    SourceRecord,
    SourceType,
    endpoint_scope,
    public_label,
)
from apimap.domain.scope import TargetScope
from apimap.infrastructure.database.inventory_repository import (
    InventoryEntry,
    InventoryRepository,
    RegistrationResult,
    inventory_transaction,
)
from apimap.infrastructure.openapi import OpenAPIImport, load_openapi
from apimap.shared.exceptions import InputError, ScopeError


@dataclass(frozen=True)
class ImportResult:
    document: OpenAPIImport
    persistence: RegistrationResult


@dataclass(frozen=True)
class EndpointDetail:
    project: Project
    entry: InventoryEntry
    sources: tuple[EndpointSource, ...]


class Inventory(CatalogSelection):
    """Use the catalog's project lock for inventory changes and review decisions."""

    async def _entry(
        self, repository: InventoryRepository, project_id: UUID, endpoint_id: UUID
    ) -> InventoryEntry:
        rows = await repository.entries(project_id, endpoint_id=endpoint_id)
        if not rows:
            raise InputError("Endpoint not found in this project. Check the UUID and --project.")
        return rows[0]

    async def add(
        self, target_id: str, method: str, path: str, summary: str | None = None
    ) -> InventoryEntry:
        try:
            key = EndpointKey.normalize(method, path)
            label = public_label(summary, limit=512)
        except ValueError as error:
            raise InputError(str(error)) from None
        registration = Registration(
            Operation(key, label), (SourceRecord(SourceType.MANUAL, "manual"),)
        )
        async with inventory_transaction(self._options) as repository:
            project = await self._project(repository, write=True, active=True)
            target = await self._target(repository, project, target_id, active=True)
            verdict = endpoint_scope(
                TargetScope(target, project.status, await repository.rules(target)), key
            )
            if not verdict.allowed:
                raise ScopeError(f"Cannot register an out-of-scope endpoint. {verdict.reason}")
            result = await repository.register(target, (registration,))
            return await self._entry(repository, project.id, result.endpoint_ids[0])

    async def import_openapi(self, path: Path, target_id: str) -> ImportResult:
        document = load_openapi(path)
        async with inventory_transaction(self._options) as repository:
            project = await self._project(repository, write=True, active=True)
            target = await self._target(repository, project, target_id, active=True)
            result = await repository.register(target, document.registrations)
            if document.registrations or not document.issues:
                repository.audit("openapi.import_completed", project.id, target.id)
        return ImportResult(document, result)

    async def entries(
        self, *, target_id: str | None = None, status: ReviewStatus | None = None
    ) -> list[InventoryEntry]:
        async with inventory_transaction(self._options) as repository:
            project = await self._project(repository, active=True)
            target = (
                await self._target(repository, project, target_id)
                if target_id is not None
                else None
            )
            return await repository.entries(
                project.id, target_id=target.id if target else None, status=status
            )

    async def show(self, endpoint_id: UUID) -> EndpointDetail:
        async with inventory_transaction(self._options) as repository:
            project = await self._project(repository, active=True)
            entry = await self._entry(repository, project.id, endpoint_id)
            sources = await repository.sources(project.id, endpoint_id)
            return EndpointDetail(project, entry, tuple(sources.get(endpoint_id, ())))

    async def export(
        self, *, target_id: str | None = None, status: ReviewStatus | None = None
    ) -> tuple[Project, list[EndpointDetail]]:
        async with inventory_transaction(self._options) as repository:
            project = await self._project(repository, active=True)
            target = (
                await self._target(repository, project, target_id)
                if target_id is not None
                else None
            )
            target_uuid = target.id if target else None
            entries = await repository.entries(project.id, target_id=target_uuid, status=status)
            sources = await repository.sources(project.id, target_id=target_uuid, status=status)
            return project, [
                EndpointDetail(project, entry, tuple(sources.get(entry.endpoint.id, ())))
                for entry in entries
            ]

    async def review(
        self, endpoint_id: UUID, status: ReviewStatus, note: str | None = None
    ) -> InventoryEntry:
        if status not in {ReviewStatus.APPROVED, ReviewStatus.REJECTED}:
            raise InputError("Endpoint review must approve or reject.")
        try:
            note = public_label(note, limit=2000)
        except ValueError as error:
            raise InputError(str(error)) from None
        async with inventory_transaction(self._options) as repository:
            project = await self._project(repository, write=True, active=True)
            entry = await self._entry(repository, project.id, endpoint_id)
            target = await self._target(repository, project, entry.endpoint.target_id)
            if status == ReviewStatus.APPROVED:
                verdict = endpoint_scope(
                    TargetScope(target, project.status, await repository.rules(target)),
                    entry.endpoint.operation.key,
                )
                if not verdict.allowed:
                    raise ScopeError(f"Cannot approve this endpoint. {verdict.reason}")
            elif target.status == Status.ARCHIVED:
                raise InputError("The target is archived. Endpoint reviews are read-only.")
            reviewed = await repository.review(entry.endpoint, status, note)
            return InventoryEntry(reviewed, target.name, entry.source_count)
