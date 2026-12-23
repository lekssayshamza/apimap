"""SQLAlchemy queries and transaction boundaries for catalog workflows."""

import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from unicodedata import normalize
from uuid import UUID, uuid4

from psycopg import Error as PsycopgError
from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import IntegrityError, ProgrammingError
from sqlalchemy.ext.asyncio import AsyncSession

from apimap.domain.catalog import Project, Status, Target, identifier_uuid
from apimap.domain.scope import Category, Effect, ScopeRule, normalize_pattern
from apimap.domain.urls import InvalidURL, NormalizedURL, parse_url
from apimap.infrastructure.database.assessment_models import AssessmentProfileRow, ScanRow
from apimap.infrastructure.database.auth_models import CredentialRow, ProfileRow
from apimap.infrastructure.database.catalog_models import (
    AuditEventRow,
    ProjectRow,
    ScopeRuleRow,
    TargetRow,
)
from apimap.infrastructure.database.discovery_models import DiscoveryCandidateRow, DiscoveryRunRow
from apimap.infrastructure.database.inventory_models import EndpointRow, EndpointSourceRow
from apimap.infrastructure.database.session import DatabaseOptions, open_database
from apimap.shared.exceptions import DatabaseError, InputError


def _project(row: ProjectRow) -> Project:
    return Project(
        row.id,
        row.slug,
        row.name,
        row.description,
        Status(row.status),
        row.created_at,
        row.updated_at,
        row.archived_at,
    )


def _target(row: TargetRow) -> Target:
    try:
        root = parse_url(row.root_url, target_root=True)
    except InvalidURL:
        raise DatabaseError("The stored target URL is invalid.") from None
    if root.host != row.root_hostname:
        raise DatabaseError("The stored target hostname does not match its root URL.")
    return Target(
        row.id,
        row.project_id,
        row.name,
        root,
        row.description,
        Status(row.status),
        row.include_subdomains,
        row.created_at,
        row.updated_at,
        row.archived_at,
        allow_private_networks=row.allow_private_networks,
        allow_loopback=row.allow_loopback,
    )


def _rule(row: ScopeRuleRow) -> ScopeRule:
    category, effect = Category(row.category), Effect(row.effect)
    try:
        if normalize_pattern(category, row.pattern) != row.pattern:
            raise InvalidURL("Unnormalized scope pattern.")
    except InvalidURL:
        raise DatabaseError("A stored scope rule is invalid.") from None
    return ScopeRule(
        row.id,
        row.project_id,
        row.target_id,
        effect,
        category,
        row.pattern,
        row.enabled,
        row.created_at,
        row.description,
    )


@asynccontextmanager
async def catalog_session(options: DatabaseOptions) -> AsyncIterator[AsyncSession]:
    async with open_database(options) as database, database.session() as session:
        try:
            async with session.begin():
                yield session
        except ProgrammingError as error:
            if isinstance(error.orig, PsycopgError) and error.orig.sqlstate == "42P01":
                raise DatabaseError(
                    "The catalog schema is missing. Run apimap db upgrade."
                ) from None
            raise


@asynccontextmanager
async def catalog_transaction(options: DatabaseOptions) -> AsyncIterator["CatalogRepository"]:
    async with catalog_session(options) as session:
        yield CatalogRepository(session)


class CatalogRepository:
    """Queries operate within the caller's transaction and the selected project."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def _flush(self) -> None:
        try:
            await self._session.flush()
        except IntegrityError as error:
            messages = {
                "uq_projects_slug": "Project slug already in use. Choose a different --slug.",
                "uq_targets_project_name": "That target name already exists in this project.",
                "uq_scope_rules_pattern": "That scope rule already exists for this target.",
            }
            if isinstance(error.orig, PsycopgError):
                constraint = error.orig.diag.constraint_name
                if constraint in messages:
                    raise InputError(messages[constraint]) from None
            raise

    async def projects(self, status: Status | None) -> list[Project]:
        query = select(ProjectRow).order_by(ProjectRow.slug)
        if status is not None:
            query = query.where(ProjectRow.status == status)
        return [_project(row) for row in await self._session.scalars(query)]

    async def project(self, identifier: str | UUID, *, write: bool = False) -> Project | None:
        project_id = identifier if isinstance(identifier, UUID) else identifier_uuid(identifier)
        key = (
            ProjectRow.id == project_id if project_id is not None else ProjectRow.slug == identifier
        )
        row = await self._session.scalar(
            select(ProjectRow).where(key).with_for_update(read=not write)
        )
        return _project(row) if row is not None else None

    async def create_project(self, name: str, slug: str, description: str | None) -> Project:
        row = ProjectRow(id=uuid4(), name=name, slug=slug, description=description)
        self._session.add(row)
        await self._flush()
        return _project(row)

    async def archive_project(self, project_id: UUID) -> Project:
        now = datetime.now(UTC)
        query = (
            update(ProjectRow)
            .where(ProjectRow.id == project_id)
            .values(
                status=Status.ARCHIVED,
                archived_at=now,
                updated_at=now,
            )
            .returning(ProjectRow)
        )
        return _project((await self._session.scalars(query)).one())

    async def targets(self, project_id: UUID, status: Status | None) -> list[Target]:
        query = select(TargetRow).where(TargetRow.project_id == project_id).order_by(TargetRow.name)
        if status is not None:
            query = query.where(TargetRow.status == status)
        return [_target(row) for row in await self._session.scalars(query)]

    async def target(self, project_id: UUID, identifier: str | UUID) -> Target | None:
        target_id = identifier if isinstance(identifier, UUID) else identifier_uuid(identifier)
        name = normalize("NFC", str(identifier).strip())
        key = TargetRow.id == target_id if target_id is not None else TargetRow.name == name
        row = await self._session.scalar(
            select(TargetRow).where(TargetRow.project_id == project_id, key)
        )
        return _target(row) if row is not None else None

    async def create_target(
        self,
        project_id: UUID,
        name: str,
        root: NormalizedURL,
        description: str | None,
        include_subdomains: bool,
    ) -> Target:
        row = TargetRow(
            id=uuid4(),
            project_id=project_id,
            name=name,
            root_url=root.text,
            root_hostname=root.host,
            description=description,
            include_subdomains=include_subdomains,
        )
        self._session.add(row)
        await self._flush()
        return _target(row)

    async def save_target(self, target: Target) -> Target:
        row = (
            await self._session.scalars(
                select(TargetRow).where(
                    TargetRow.project_id == target.project_id, TargetRow.id == target.id
                )
            )
        ).one()
        row.name = target.name
        row.root_url = target.root.text
        row.root_hostname = target.root.host
        row.description = target.description
        row.include_subdomains = target.include_subdomains
        row.allow_private_networks = target.allow_private_networks
        row.allow_loopback = target.allow_loopback
        row.status = target.status
        row.archived_at = target.archived_at
        row.updated_at = datetime.now(UTC)
        await self._flush()
        return _target(row)

    async def rules(self, target: Target) -> tuple[ScopeRule, ...]:
        query = (
            select(ScopeRuleRow)
            .where(
                ScopeRuleRow.project_id == target.project_id,
                ScopeRuleRow.target_id == target.id,
            )
            .order_by(ScopeRuleRow.category, ScopeRuleRow.effect, ScopeRuleRow.pattern)
        )
        return tuple(_rule(row) for row in await self._session.scalars(query))

    async def touch_target(self, target: Target) -> None:
        await self._session.execute(
            update(TargetRow)
            .where(
                TargetRow.project_id == target.project_id,
                TargetRow.id == target.id,
            )
            .values(updated_at=datetime.now(UTC))
        )

    async def create_rule(
        self,
        target: Target,
        effect: Effect,
        category: Category,
        pattern: str,
        description: str | None,
    ) -> ScopeRule:
        row = ScopeRuleRow(
            id=uuid4(),
            project_id=target.project_id,
            target_id=target.id,
            effect=effect,
            category=category,
            pattern=pattern,
            description=description,
        )
        self._session.add(row)
        await self._flush()
        return _rule(row)

    async def change_rule(
        self, target: Target, rule_id: UUID, *, enabled: bool | None
    ) -> ScopeRule:
        row = await self._session.scalar(
            select(ScopeRuleRow).where(
                ScopeRuleRow.project_id == target.project_id,
                ScopeRuleRow.target_id == target.id,
                ScopeRuleRow.id == rule_id,
            )
        )
        if row is None:
            raise InputError(
                "No such scope rule in this target. Use target scope show to find its UUID."
            )
        if enabled is None:
            await self._session.delete(row)
        else:
            row.enabled = enabled
        return _rule(row)

    async def dependent_counts(
        self, project_id: UUID, target_id: UUID | None
    ) -> tuple[int, int, int, int, int, int, int, int]:
        targets = (
            select(func.count()).select_from(TargetRow).where(TargetRow.project_id == project_id)
        )
        rules = (
            select(func.count())
            .select_from(ScopeRuleRow)
            .where(
                ScopeRuleRow.project_id == project_id,
            )
        )
        endpoints = (
            select(func.count())
            .select_from(EndpointRow)
            .where(EndpointRow.project_id == project_id)
        )
        sources = (
            select(func.count())
            .select_from(EndpointSourceRow)
            .where(EndpointSourceRow.project_id == project_id)
        )
        if target_id is not None:
            targets = targets.where(TargetRow.id == target_id)
            rules = rules.where(ScopeRuleRow.target_id == target_id)
            endpoints = endpoints.where(EndpointRow.target_id == target_id)
            sources = sources.where(EndpointSourceRow.target_id == target_id)
        query = select(*(count.scalar_subquery() for count in (targets, rules, endpoints, sources)))
        target_count, rule_count, endpoint_count, source_count = (
            await self._session.execute(query)
        ).one()
        dependent_counts = []
        for model in (DiscoveryRunRow, DiscoveryCandidateRow, ProfileRow, CredentialRow):
            query = select(func.count()).select_from(model).where(model.project_id == project_id)
            if target_id is not None:
                query = query.where(model.target_id == target_id)
            dependent_counts.append((await self._session.scalar(query)) or 0)
        return (
            target_count,
            rule_count,
            endpoint_count,
            source_count,
            dependent_counts[0],
            dependent_counts[1],
            dependent_counts[2],
            dependent_counts[3],
        )

    async def ensure_assessment_deletion_allowed(
        self, project_id: UUID, target_id: UUID | None
    ) -> None:
        scans = select(ScanRow.id).where(ScanRow.project_id == project_id)
        if target_id is not None:
            scans = scans.where(ScanRow.target_id == target_id)
        if await self._session.scalar(select(scans.exists())):
            raise InputError(
                "Assessment scan history prevents permanent deletion. Archive it instead."
            )
        if target_id is None and await self._session.scalar(
            select(
                select(AssessmentProfileRow.id)
                .where(AssessmentProfileRow.project_id == project_id)
                .exists()
            )
        ):
            raise InputError("Delete this project's custom assessment profiles before deleting it.")

    async def delete(self, project_id: UUID, target_id: UUID | None) -> None:
        await self.ensure_assessment_deletion_allowed(project_id, target_id)
        rules = delete(ScopeRuleRow).where(ScopeRuleRow.project_id == project_id)
        sources = delete(EndpointSourceRow).where(EndpointSourceRow.project_id == project_id)
        endpoints = delete(EndpointRow).where(EndpointRow.project_id == project_id)
        targets = delete(TargetRow).where(TargetRow.project_id == project_id)
        if target_id is not None:
            rules = rules.where(ScopeRuleRow.target_id == target_id)
            sources = sources.where(EndpointSourceRow.target_id == target_id)
            endpoints = endpoints.where(EndpointRow.target_id == target_id)
            targets = targets.where(TargetRow.id == target_id)
        await self._session.execute(sources)
        await self._session.execute(endpoints)
        await self._session.execute(rules)
        await self._session.execute(targets)
        if target_id is None:
            await self._session.execute(delete(ProjectRow).where(ProjectRow.id == project_id))

    def audit(
        self,
        action: str,
        project_id: UUID,
        target_id: UUID | None = None,
        rule_id: UUID | None = None,
        *,
        endpoint_id: UUID | None = None,
        profile_id: UUID | None = None,
    ) -> None:
        self._session.add(
            AuditEventRow(
                id=uuid4(),
                project_id=project_id,
                target_id=target_id,
                rule_id=rule_id,
                endpoint_id=endpoint_id,
                profile_id=profile_id,
                action=action,
                actor_uid=os.getuid(),
            )
        )
