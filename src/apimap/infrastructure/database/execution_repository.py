"""Lease fencing and durable execution controls under the parent scan lock."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import timedelta
from uuid import UUID

from sqlalchemy import func, select

from apimap.domain.assessment.execution import (
    BudgetExhausted,
    ExecutionCancelled,
    ExecutionDenied,
    LeaseUnavailable,
)
from apimap.domain.assessment.scans import (
    ASSESSMENT_AUTHORIZATION_SECONDS,
    AuthenticationReferencePin,
    Scan,
    ScanStatus,
    TaskStatus,
)
from apimap.domain.catalog import TargetContext
from apimap.infrastructure.credential_crypto import EncryptedCredential
from apimap.infrastructure.database.assessment_models import ScanExecutionRow, ScanRow, ScanTaskRow
from apimap.infrastructure.database.assessment_repository import (
    AssessmentRepository,
    _scan,
    _task,
)
from apimap.infrastructure.database.auth_repository import AuthRepository
from apimap.infrastructure.database.catalog_repository import catalog_session
from apimap.infrastructure.database.session import DatabaseOptions
from apimap.shared.exceptions import InputError


@asynccontextmanager
async def execution_transaction(
    options: DatabaseOptions, token: UUID | None = None
) -> AsyncIterator["ExecutionRepository"]:
    async with catalog_session(options) as session:
        repository = ExecutionRepository(session)
        repository.execution_token = token
        yield repository


class ExecutionRepository(AssessmentRepository):
    async def encrypted_for_reference(
        self, owner: TargetContext, reference: AuthenticationReferencePin
    ) -> EncryptedCredential:
        # The executor has verified the pinned revision in this project-locked transaction.
        return await AuthRepository(self._session).encrypted_for_owner(owner, reference.id)

    async def _control(
        self, owner: TargetContext, scan_id: UUID
    ) -> tuple[ScanRow, ScanExecutionRow]:
        row = await self._session.scalar(
            select(ScanRow)
            .where(
                ScanRow.project_id == owner.project_id,
                ScanRow.target_id == owner.target_id,
                ScanRow.id == scan_id,
            )
            .with_for_update()
        )
        if row is None:
            raise InputError("No such assessment scan on this target.")
        control = await self._session.get(ScanExecutionRow, scan_id)
        if control is None:
            control = ScanExecutionRow(
                scan_id=scan_id,
                project_id=owner.project_id,
                target_id=owner.target_id,
                authorization_expires_at=(
                    row.created_at + timedelta(seconds=ASSESSMENT_AUTHORIZATION_SECONDS)
                ),
                requests_used=0,
            )
            self._session.add(control)
            await self._session.flush()
        return row, control

    async def acquire(self, owner: TargetContext, scan_id: UUID, seconds: float) -> Scan:
        row, control = await self._control(owner, scan_id)
        now = (await self._session.execute(select(func.clock_timestamp()))).scalar_one()
        if (
            control.owner_token is not None
            and control.expires_at is not None
            and control.expires_at > now
        ):
            raise LeaseUnavailable("Another process owns this scan execution lease.")
        if self.execution_token is None:
            raise InputError("Execution requires an owner token.")
        control.owner_token = self.execution_token
        control.acquired_at = control.heartbeat_at = now
        control.expires_at = now + timedelta(seconds=seconds)
        await self._session.flush()
        return _scan(row)

    async def control(
        self, owner: TargetContext, scan_id: UUID, *, authorize: bool = True
    ) -> ScanExecutionRow:
        _, control = await self._control(owner, scan_id)
        await self._assert_execution_owner(scan_id)
        if authorize:
            now = (await self._session.execute(select(func.clock_timestamp()))).scalar_one()
            if control.cancel_requested_at is not None:
                raise ExecutionCancelled("Assessment cancellation was requested.")
            if control.revoked_at is not None or control.authorization_expires_at <= now:
                raise ExecutionDenied("Assessment authorization is revoked or expired.")
        return control

    async def heartbeat(self, owner: TargetContext, scan_id: UUID, seconds: float) -> None:
        control = await self.control(owner, scan_id)
        now = (await self._session.execute(select(func.clock_timestamp()))).scalar_one()
        control.heartbeat_at = now
        control.expires_at = now + timedelta(seconds=seconds)

    async def release(self, owner: TargetContext, scan_id: UUID) -> None:
        control = await self.control(owner, scan_id, authorize=False)
        control.owner_token = None
        control.acquired_at = control.heartbeat_at = control.expires_at = None

    async def record_execution_cancellation(self, owner: TargetContext, scan_id: UUID) -> None:
        control = await self.control(owner, scan_id, authorize=False)
        control.cancel_requested_at = (
            await self._session.execute(select(func.clock_timestamp()))
        ).scalar_one()

    async def request_stop(
        self, owner: TargetContext, scan_id: UUID, *, revoke: bool = False
    ) -> None:
        scan, control = await self._control(owner, scan_id)
        if scan.status in (ScanStatus.COMPLETED, ScanStatus.CANCELLED, ScanStatus.FAILED):
            raise InputError("This scan is already terminal.")
        now = (await self._session.execute(select(func.clock_timestamp()))).scalar_one()
        if revoke:
            control.revoked_at = now
        else:
            control.cancel_requested_at = now
            if control.owner_token is None or (
                control.expires_at is not None and control.expires_at <= now
            ):
                current = _scan(scan)
                if current.status == ScanStatus.INTERRUPTED:
                    current = current.resume(now)
                for row in await self._session.scalars(
                    select(ScanTaskRow).where(ScanTaskRow.scan_id == scan_id)
                ):
                    task = _task(current, row)
                    if task.status in (TaskStatus.PENDING, TaskStatus.RUNNING):
                        stopped = task.stop(now)
                        row.status, row.completed_at = stopped.status, stopped.completed_at
                        row.error_code = None
                cancelled = current.transition(ScanStatus.CANCELLED, now)
                scan.status, scan.completed_at = cancelled.status, cancelled.completed_at

    async def recover(self, owner: TargetContext, scan_id: UUID) -> Scan:
        row = await self._scan_row(owner, scan_id, lock=True)
        scan = _scan(row)
        now = (await self._session.execute(select(func.clock_timestamp()))).scalar_one()
        if scan.status in (ScanStatus.RUNNING, ScanStatus.QUEUED):
            scan = scan.transition(ScanStatus.INTERRUPTED, now)
            row.status, row.completed_at = scan.status, scan.completed_at
        if scan.status != ScanStatus.INTERRUPTED:
            raise InputError("Only interrupted or abandoned running scans can resume.")
        for task_row in await self._session.scalars(
            select(ScanTaskRow).where(ScanTaskRow.scan_id == scan_id)
        ):
            task = _task(scan, task_row)
            if task.status == TaskStatus.RUNNING:
                recovered = task.recover(scan, now)
                task_row.status = recovered.status
                task_row.completed_at = recovered.completed_at
                task_row.error_code = recovered.error_code
        await self._session.flush()
        return scan

    async def resume(self, owner: TargetContext, scan_id: UUID) -> Scan:
        row = await self._scan_row(owner, scan_id, lock=True)
        now = (await self._session.execute(select(func.clock_timestamp()))).scalar_one()
        scan = _scan(row).resume(now)
        row.status, row.completed_at, row.error_code = scan.status, None, None
        return scan

    async def reserve_request(
        self, owner: TargetContext, scan_id: UUID, task_id: UUID
    ) -> tuple[int, int]:
        control = await self.control(owner, scan_id)
        scan = await self.scan(owner, scan_id)
        row = await self._require_task(scan, task_id)
        limits = scan.configuration.ceilings or scan.configuration.settings.limits
        if scan.status != ScanStatus.RUNNING or row.status != TaskStatus.RUNNING:
            raise ExecutionDenied("HTTP requires a running scan and task.")
        if (
            control.requests_used >= limits.request_budget
            or row.requests_used >= limits.task_request_budget
        ):
            raise BudgetExhausted("The scan or task HTTP request budget is exhausted.")
        control.requests_used += 1
        row.requests_used += 1
        return (
            limits.request_budget - control.requests_used,
            limits.task_request_budget - row.requests_used,
        )
