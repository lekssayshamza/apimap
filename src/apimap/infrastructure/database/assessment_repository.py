"""Project-scoped assessment storage inside catalog transactions."""

import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from psycopg import Error as PsycopgError
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from apimap.domain.assessment.execution import ExecutionDenied, LeaseLost
from apimap.domain.assessment.modules import ApprovedEndpoint, Mode
from apimap.domain.assessment.profiles import CustomProfile, ProfileDefinition, ProfileSettings
from apimap.domain.assessment.scans import (
    AuthenticationReferencePin,
    AuthorizationSnapshot,
    CheckExecution,
    CheckObservation,
    CheckResult,
    ErrorCode,
    Outcome,
    Scan,
    ScanSnapshot,
    ScanStatus,
    ScanTask,
    TaskStatus,
)
from apimap.domain.authentication import AuthMethod
from apimap.domain.catalog import Project, TargetContext
from apimap.domain.endpoints import EndpointKey, ReviewStatus
from apimap.infrastructure.database.assessment_models import (
    AssessmentProfileRow,
    CheckExecutionRow,
    ScanExecutionRow,
    ScanRow,
    ScanTaskRow,
)
from apimap.infrastructure.database.auth_models import ProfileRow
from apimap.infrastructure.database.catalog_repository import CatalogRepository, catalog_session
from apimap.infrastructure.database.inventory_models import EndpointRow
from apimap.infrastructure.database.session import DatabaseOptions
from apimap.shared.exceptions import InputError


def _profile(row: AssessmentProfileRow) -> CustomProfile:
    return CustomProfile(
        id=row.id,
        project_id=row.project_id,
        name=row.name,
        description=row.description,
        settings=ProfileSettings.model_validate_json(json.dumps(row.configuration)),
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def _scan(row: ScanRow) -> Scan:
    try:
        configuration = ScanSnapshot.model_validate_json(json.dumps(row.configuration_snapshot))
        authorization = AuthorizationSnapshot.model_validate_json(
            json.dumps(row.authorization_context)
        )
    except ValidationError:
        if "format_version" in row.configuration_snapshot:
            raise ExecutionDenied("The stored assessment plan or receipt is malformed.") from None
        raise
    if configuration.format_version == 2 and (
        row.mode != configuration.settings.mode
        or (row.mode == Mode.ACTIVE) != (authorization.active_acknowledged_at is not None)
    ):
        raise ExecutionDenied("The stored assessment plan or receipt contradicts the scan mode.")
    return Scan(
        id=row.id,
        owner=TargetContext(row.project_id, row.target_id),
        assessment_profile_id=row.assessment_profile_id,
        configuration=configuration,
        authorization=authorization,
        created_at=row.created_at,
        status=ScanStatus(row.status),
        started_at=row.started_at,
        completed_at=row.completed_at,
        error_code=ErrorCode(row.error_code) if row.error_code else None,
    )


def _task(scan: Scan, row: ScanTaskRow) -> ScanTask:
    task = ScanTask(
        id=row.id,
        owner=TargetContext(row.project_id, row.target_id),
        scan_id=row.scan_id,
        module=scan.configuration.module(row.module_id),
        endpoint_id=row.endpoint_id,
        status=TaskStatus(row.status),
        attempt_count=row.attempt_count,
        started_at=row.started_at,
        completed_at=row.completed_at,
        error_code=ErrorCode(row.error_code) if row.error_code else None,
    )
    if (row.module_version, row.task_key, row.kind) != (task.module.version, task.key, task.kind):
        raise ValueError("The stored task identity differs from the scan snapshot.")
    task.validate_scan(scan)
    return task


def _check(task: ScanTask, row: CheckExecutionRow) -> CheckExecution:
    check = CheckExecution(
        id=row.id,
        owner=TargetContext(row.project_id, row.target_id),
        scan_id=row.scan_id,
        task_id=row.scan_task_id,
        module=task.module,
        observation=CheckObservation(
            check_key=row.check_key,
            status=Outcome(row.status),
            result=CheckResult.model_validate_json(json.dumps(row.result)),
            started_at=row.started_at,
            completed_at=row.completed_at,
        ),
    )
    check.validate_task(task)
    return check


@asynccontextmanager
async def assessment_transaction(options: DatabaseOptions) -> AsyncIterator["AssessmentRepository"]:
    async with catalog_session(options) as session:
        yield AssessmentRepository(session)


class AssessmentRepository(CatalogRepository):
    execution_token: UUID | None = None
    _exclusive_project: UUID | None = None

    async def project(self, identifier: str | UUID, *, write: bool = False) -> Project | None:
        project = await super().project(identifier, write=write)
        if write and project is not None:
            self._exclusive_project = project.id
        return project

    async def _assert_execution_owner(self, scan_id: UUID, *, required: bool = False) -> None:
        execution = await self._session.get(ScanExecutionRow, scan_id)
        if required and execution is None:
            raise LeaseLost("Mutating a V2 scan requires a valid execution lease.")
        if execution is not None:
            now = (await self._session.execute(select(func.clock_timestamp()))).scalar_one()
            if (
                self.execution_token is None
                or execution.owner_token != self.execution_token
                or execution.expires_at is None
                or execution.expires_at <= now
            ):
                raise LeaseLost("The scan execution lease is unavailable or has expired.")

    async def profiles(self, project_id: UUID) -> list[CustomProfile]:
        rows = await self._session.scalars(
            select(AssessmentProfileRow)
            .where(AssessmentProfileRow.project_id == project_id)
            .order_by(AssessmentProfileRow.name, AssessmentProfileRow.id)
        )
        return [_profile(row) for row in rows]

    async def _profile_row(self, project_id: UUID, profile_id: UUID) -> AssessmentProfileRow:
        row = await self._session.scalar(
            select(AssessmentProfileRow).where(
                AssessmentProfileRow.project_id == project_id,
                AssessmentProfileRow.id == profile_id,
            )
        )
        if row is None:
            raise InputError("No such assessment profile in this project.")
        return row

    async def profile(self, project_id: UUID, profile_id: UUID) -> CustomProfile:
        return _profile(await self._profile_row(project_id, profile_id))

    async def _flush_profile(self) -> None:
        try:
            await self._session.flush()
        except IntegrityError as error:
            if (
                isinstance(error.orig, PsycopgError)
                and error.orig.diag.constraint_name == "uq_assessment_profiles_name"
            ):
                raise InputError(
                    "That assessment profile name already exists in this project."
                ) from None
            raise

    async def create_profile(
        self, project_id: UUID, definition: ProfileDefinition
    ) -> CustomProfile:
        row = AssessmentProfileRow(
            id=uuid4(),
            project_id=project_id,
            name=definition.name,
            description=definition.description,
            configuration=definition.settings.model_dump(mode="json"),
        )
        self._session.add(row)
        await self._flush_profile()
        return _profile(row)

    async def update_profile(
        self, project_id: UUID, profile_id: UUID, definition: ProfileDefinition
    ) -> CustomProfile:
        row = await self._profile_row(project_id, profile_id)
        row.name = definition.name
        row.description = definition.description
        row.configuration = definition.settings.model_dump(mode="json")
        row.updated_at = max(datetime.now(UTC), row.updated_at + timedelta(microseconds=1))
        await self._flush_profile()
        return _profile(row)

    async def delete_profile(self, project_id: UUID, profile_id: UUID) -> None:
        await self._session.delete(await self._profile_row(project_id, profile_id))

    async def approved_endpoints(
        self, owner: TargetContext, ids: tuple[UUID, ...]
    ) -> tuple[ApprovedEndpoint, ...]:
        if not ids:
            return ()
        rows = await self._session.execute(
            select(EndpointRow.id, EndpointRow.method, EndpointRow.path)
            .where(
                EndpointRow.project_id == owner.project_id,
                EndpointRow.target_id == owner.target_id,
                EndpointRow.id.in_(ids),
                EndpointRow.review_status == ReviewStatus.APPROVED,
            )
            .order_by(EndpointRow.id)
        )
        return tuple(
            ApprovedEndpoint(endpoint_id, EndpointKey.normalize(method, path))
            for endpoint_id, method, path in rows
        )

    async def validate_authentication_selection(
        self, owner: TargetContext, ids: tuple[UUID, ...]
    ) -> None:
        if not ids:
            return
        rows = list(
            await self._session.scalars(
                select(ProfileRow.id).where(
                    ProfileRow.project_id == owner.project_id,
                    ProfileRow.target_id == owner.target_id,
                    ProfileRow.id.in_(ids),
                )
            )
        )
        if len(rows) != len(ids):
            raise InputError("Scan authentication references must belong to this target.")

    async def authentication_references(
        self, owner: TargetContext, ids: tuple[UUID, ...]
    ) -> tuple[AuthenticationReferencePin, ...]:
        if not ids:
            return ()
        rows = await self._session.execute(
            select(ProfileRow.id, ProfileRow.method, ProfileRow.updated_at)
            .where(
                ProfileRow.project_id == owner.project_id,
                ProfileRow.target_id == owner.target_id,
                ProfileRow.id.in_(ids),
            )
            .order_by(ProfileRow.id)
        )
        return tuple(
            AuthenticationReferencePin(id=id_, method=AuthMethod(method), revision=updated_at)
            for id_, method, updated_at in rows
        )

    async def create_scan(self, scan: Scan) -> None:
        configuration = ScanSnapshot.model_validate(scan.configuration)
        if configuration.format_version is not None:
            raise InputError(
                "This insertion requires a V1 assessment snapshot. Accept V2 plans explicitly."
            )
        scan.verify_authorization_receipt()
        await self._insert_scan(scan, configuration)

    async def _insert_accepted_plan(self, scan: Scan) -> None:
        if self._exclusive_project != scan.owner.project_id:
            raise InputError("Plan acceptance requires the exclusive project lock.")
        configuration = ScanSnapshot.model_validate(scan.configuration)
        if configuration.format_version != 2 or scan.status != ScanStatus.CREATED:
            raise ValueError("Plan acceptance requires a new V2 scan.")
        scan.verify_authorization_receipt()
        await self._insert_scan(scan, configuration)

    async def _insert_scan(self, scan: Scan, configuration: ScanSnapshot) -> None:
        self._session.add(
            ScanRow(
                id=scan.id,
                project_id=scan.owner.project_id,
                target_id=scan.owner.target_id,
                assessment_profile_id=scan.assessment_profile_id,
                mode=scan.mode,
                status=scan.status,
                configuration_snapshot=configuration.model_dump(mode="json"),
                authorization_context=scan.authorization.model_dump(mode="json"),
                created_at=scan.created_at,
            )
        )
        await self._session.flush()

    async def _scan_row(
        self, owner: TargetContext, scan_id: UUID, *, lock: bool = False
    ) -> ScanRow:
        query = select(ScanRow).where(
            ScanRow.project_id == owner.project_id,
            ScanRow.target_id == owner.target_id,
            ScanRow.id == scan_id,
        )
        if lock:
            query = query.with_for_update()
        row = await self._session.scalar(query)
        if row is None:
            raise InputError("No such assessment scan on this target.")
        if lock:
            await self._assert_execution_owner(
                scan_id, required="format_version" in row.configuration_snapshot
            )
        return row

    async def scan(self, owner: TargetContext, scan_id: UUID, *, lock: bool = False) -> Scan:
        return _scan(await self._scan_row(owner, scan_id, lock=lock))

    async def scans(self, owner: TargetContext) -> list[Scan]:
        return [
            _scan(row)
            for row in await self._session.scalars(
                select(ScanRow)
                .where(
                    ScanRow.project_id == owner.project_id,
                    ScanRow.target_id == owner.target_id,
                )
                .order_by(ScanRow.created_at.desc(), ScanRow.id)
            )
        ]

    async def transition_scan(
        self, owner: TargetContext, scan_id: UUID, status: ScanStatus, error: ErrorCode | None
    ) -> Scan:
        row = await self._scan_row(owner, scan_id, lock=True)
        updated = _scan(row).transition(status, datetime.now(UTC), error)
        if status == ScanStatus.COMPLETED:
            unfinished = select(ScanTaskRow.id).where(
                ScanTaskRow.project_id == owner.project_id,
                ScanTaskRow.target_id == owner.target_id,
                ScanTaskRow.scan_id == scan_id,
                ScanTaskRow.status.in_((TaskStatus.PENDING, TaskStatus.RUNNING)),
            )
            if await self._session.scalar(select(unfinished.exists())):
                raise InputError(
                    "Cannot complete an assessment scan with pending or running tasks."
                )
        row.status = updated.status
        row.started_at = updated.started_at
        row.completed_at = updated.completed_at
        row.error_code = updated.error_code
        return updated

    async def _task_row(
        self, scan: Scan, *, task_id: UUID | None = None, task_key: str | None = None
    ) -> ScanTaskRow | None:
        identity = (
            ScanTaskRow.id == task_id if task_id is not None else ScanTaskRow.task_key == task_key
        )
        return await self._session.scalar(
            select(ScanTaskRow).where(
                ScanTaskRow.project_id == scan.owner.project_id,
                ScanTaskRow.target_id == scan.owner.target_id,
                ScanTaskRow.scan_id == scan.id,
                identity,
            )
        )

    async def _require_task(self, scan: Scan, task_id: UUID) -> ScanTaskRow:
        row = await self._task_row(scan, task_id=task_id)
        if row is None:
            raise InputError("No such assessment task in this scan.")
        return row

    async def create_task(
        self, owner: TargetContext, scan_id: UUID, module_id: str, endpoint_id: UUID | None
    ) -> ScanTask:
        scan = await self.scan(owner, scan_id, lock=True)
        task = ScanTask(uuid4(), owner, scan.id, scan.configuration.module(module_id), endpoint_id)
        task.validate_scan(scan)
        existing = await self._task_row(scan, task_key=task.key)
        if existing is not None:
            return _task(scan, existing)
        if scan.status not in (ScanStatus.CREATED, ScanStatus.QUEUED, ScanStatus.RUNNING):
            raise InputError("A terminal scan cannot accept new tasks.")
        self._session.add(
            ScanTaskRow(
                id=task.id,
                project_id=owner.project_id,
                target_id=owner.target_id,
                scan_id=scan.id,
                endpoint_id=task.endpoint_id,
                kind=task.kind,
                module_id=task.module.module_id,
                module_version=task.module.version,
                task_key=task.key,
                status=task.status,
                attempt_count=task.attempt_count,
            )
        )
        await self._session.flush()
        return task

    async def task(self, scan: Scan, task_id: UUID) -> ScanTask:
        return _task(scan, await self._require_task(scan, task_id))

    async def tasks(self, scan: Scan) -> list[ScanTask]:
        rows = await self._session.scalars(
            select(ScanTaskRow)
            .where(
                ScanTaskRow.project_id == scan.owner.project_id,
                ScanTaskRow.target_id == scan.owner.target_id,
                ScanTaskRow.scan_id == scan.id,
            )
            .order_by(ScanTaskRow.task_key)
        )
        return [_task(scan, row) for row in rows]

    async def transition_task(
        self,
        owner: TargetContext,
        scan_id: UUID,
        task_id: UUID,
        status: TaskStatus,
        error: ErrorCode | None,
    ) -> ScanTask:
        scan = await self.scan(owner, scan_id, lock=True)
        row = await self._require_task(scan, task_id)
        task = _task(scan, row)
        updated = task.transition(scan, status, datetime.now(UTC), error)
        row.status = updated.status
        row.attempt_count = updated.attempt_count
        row.started_at = updated.started_at
        row.completed_at = updated.completed_at
        row.error_code = updated.error_code
        return updated

    async def _check_rows(self, task: ScanTask, key: str | None = None) -> list[CheckExecutionRow]:
        query = select(CheckExecutionRow).where(
            CheckExecutionRow.project_id == task.owner.project_id,
            CheckExecutionRow.target_id == task.owner.target_id,
            CheckExecutionRow.scan_id == task.scan_id,
            CheckExecutionRow.scan_task_id == task.id,
        )
        if key is not None:
            query = query.where(CheckExecutionRow.check_key == key)
        return list(await self._session.scalars(query.order_by(CheckExecutionRow.check_key)))

    async def create_check(
        self, owner: TargetContext, scan_id: UUID, task_id: UUID, observation: CheckObservation
    ) -> CheckExecution:
        scan = await self.scan(owner, scan_id, lock=True)
        task = await self.task(scan, task_id)
        check = CheckExecution(uuid4(), owner, scan.id, task.id, task.module, observation)
        check.validate_task(task)
        rows = await self._check_rows(task, observation.check_key)
        if rows:
            existing = _check(task, rows[0])
            if existing.observation != observation:
                raise InputError("The check identity already has a different recorded outcome.")
            return existing
        if scan.status != ScanStatus.RUNNING or task.status != TaskStatus.RUNNING:
            raise InputError("New check outcomes require a running scan and task.")
        if observation.completed_at > datetime.now(UTC):
            raise InputError("Check completion cannot be recorded in the future.")
        self._session.add(
            CheckExecutionRow(
                id=check.id,
                project_id=owner.project_id,
                target_id=owner.target_id,
                scan_id=scan.id,
                scan_task_id=task.id,
                module_id=task.module.module_id,
                module_version=task.module.version,
                check_key=observation.check_key,
                status=observation.status,
                result=observation.result.model_dump(mode="json"),
                started_at=observation.started_at,
                completed_at=observation.completed_at,
            )
        )
        await self._session.flush()
        return check

    async def checks(self, task: ScanTask) -> list[CheckExecution]:
        return [_check(task, row) for row in await self._check_rows(task)]

    async def check(self, task: ScanTask, key: str) -> CheckExecution:
        rows = await self._check_rows(task, key)
        if not rows:
            raise InputError("No such check execution in this task.")
        return _check(task, rows[0])
