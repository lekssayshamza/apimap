"""Manage profiles and assessment history through short catalog transactions."""

import os
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from hashlib import sha256
from uuid import UUID, uuid4

from pydantic import ValidationError

from apimap.application.catalog import CatalogSelection
from apimap.domain.assessment.modules import BUILTIN_REGISTRY, Mode, ModuleRegistry, canonical_json
from apimap.domain.assessment.profiles import (
    CustomProfile,
    ExecutionLimits,
    ProfileDefinition,
    ProfileSettings,
    builtin_profile,
    copy_builtin,
)
from apimap.domain.assessment.scans import (
    MAX_AUTH_PROFILES,
    MAX_ENDPOINTS,
    AuthorizationReceipt,
    AuthorizationSnapshot,
    CheckExecution,
    CheckObservation,
    ConfirmationMethod,
    EndpointIdentityPin,
    ErrorCode,
    ExecutionCeilings,
    PinnedModule,
    ProfileSourcePin,
    ResolvedPlan,
    Scan,
    ScanSnapshot,
    ScanStatus,
    ScanTask,
    ScopeSnapshot,
    SnapshotReferences,
    TaskStatus,
)
from apimap.domain.catalog import Project, Status, TargetContext
from apimap.domain.endpoints import ReviewStatus, endpoint_scope
from apimap.domain.scope import TargetScope
from apimap.infrastructure.database.assessment_repository import (
    AssessmentRepository,
    assessment_transaction,
)
from apimap.infrastructure.database.session import DatabaseOptions
from apimap.infrastructure.workspace import WorkspacePaths
from apimap.shared.exceptions import InputError


class StalePlan(InputError):
    """Current authoritative data no longer matches the reviewed plan."""

    def __init__(self) -> None:
        super().__init__("The assessment plan is stale. Resolve and review it again.")


class StaleProfile(InputError):
    """The profile changed after it was read for editing or deletion."""

    def __init__(self) -> None:
        super().__init__("The assessment profile changed. Reopen it and reapply your changes.")


class Assessment(CatalogSelection):
    def __init__(
        self,
        paths: WorkspacePaths,
        options: DatabaseOptions,
        project_override: str | None = None,
        *,
        registry: ModuleRegistry = BUILTIN_REGISTRY,
    ) -> None:
        super().__init__(paths, options, project_override)
        self._registry = registry

    @asynccontextmanager
    async def _project_operation(
        self, *, write: bool = False, active: bool = False
    ) -> AsyncIterator[tuple[AssessmentRepository, Project]]:
        try:
            async with assessment_transaction(self._options) as repository:
                project = await self._project(repository, write=write, active=write or active)
                yield repository, project
        except ValidationError:
            raise InputError("Assessment data does not match its schema or bounds.") from None
        except ValueError as error:
            raise InputError(str(error)) from None

    @asynccontextmanager
    async def _target_operation(
        self, target_id: UUID, *, active: bool = False
    ) -> AsyncIterator[tuple[AssessmentRepository, TargetContext]]:
        async with self._project_operation(active=active) as (repository, project):
            target = await self._target(repository, project, target_id, active=active)
            yield repository, TargetContext(project.id, target.id)

    def _resolved(self, definition: ProfileDefinition) -> ProfileDefinition:
        try:
            settings = ProfileSettings.model_validate(definition.settings)
            return ProfileDefinition(
                name=definition.name,
                description=definition.description,
                settings=settings.resolved(self._registry, check_contracts=True),
            )
        except ValidationError:
            raise InputError("Assessment data does not match its schema or bounds.") from None
        except ValueError as error:
            raise InputError(str(error)) from None

    async def create_profile(self, definition: ProfileDefinition) -> CustomProfile:
        resolved = self._resolved(definition)
        async with self._project_operation(write=True) as (repository, project):
            return await repository.create_profile(project.id, resolved)

    async def copy_profile(self, builtin: str, name: str) -> CustomProfile:
        try:
            definition = copy_builtin(builtin, name)
        except ValidationError:
            raise InputError("Assessment data does not match its schema or bounds.") from None
        except ValueError as error:
            raise InputError(str(error)) from None
        return await self.create_profile(definition)

    async def profile(self, profile_id: UUID) -> CustomProfile:
        async with self._project_operation() as (repository, project):
            return await repository.profile(project.id, profile_id)

    async def profiles(self) -> list[CustomProfile]:
        async with self._project_operation() as (repository, project):
            return await repository.profiles(project.id)

    async def update_profile(
        self,
        profile_id: UUID,
        definition: ProfileDefinition,
        *,
        expected_revision: datetime | None = None,
    ) -> CustomProfile:
        async with self._project_operation(write=True) as (repository, project):
            current = await repository.profile(project.id, profile_id)
            if expected_revision is not None and expected_revision != current.updated_at:
                raise StaleProfile()
            return await repository.update_profile(
                project.id, profile_id, self._resolved(definition)
            )

    async def delete_profile(
        self, profile_id: UUID, *, expected_revision: datetime | None = None
    ) -> None:
        async with self._project_operation(write=True) as (repository, project):
            if expected_revision is not None:
                current = await repository.profile(project.id, profile_id)
                if expected_revision != current.updated_at:
                    raise StaleProfile()
            await repository.delete_profile(project.id, profile_id)

    async def resolve_plan(
        self,
        target_id: UUID,
        *,
        builtin: str | None = None,
        profile_id: UUID | None = None,
        endpoint_ids: tuple[UUID, ...] = (),
        authentication_ids: tuple[UUID, ...] = (),
    ) -> ResolvedPlan:
        async with self._project_operation(active=True) as (repository, project):
            return await self._resolve_plan(
                repository,
                project,
                target_id,
                builtin,
                profile_id,
                endpoint_ids,
                authentication_ids,
            )

    async def _resolve_plan(
        self,
        repository: AssessmentRepository,
        project: Project,
        target_id: UUID,
        builtin: str | None,
        profile_id: UUID | None,
        endpoint_ids: tuple[UUID, ...],
        authentication_ids: tuple[UUID, ...],
    ) -> ResolvedPlan:
        if (builtin is None) == (profile_id is None):
            raise InputError("Select exactly one built-in or custom assessment profile.")
        if (
            len(endpoint_ids) > MAX_ENDPOINTS
            or len(authentication_ids) > MAX_AUTH_PROFILES
            or len(set(endpoint_ids)) != len(endpoint_ids)
            or len(set(authentication_ids)) != len(authentication_ids)
        ):
            raise InputError(
                "Plan endpoint and authentication selections must be unique and bounded."
            )
        target = await self._target(repository, project, target_id, active=True)
        owner = TargetContext(project.id, target.id)
        profile = (
            await repository.profile(project.id, profile_id)
            if profile_id is not None
            else builtin_profile(builtin or "")
        )
        definition_digest = sha256(
            canonical_json(profile.settings.model_dump(mode="json"))
        ).hexdigest()
        resolved = profile.settings.resolved(self._registry)
        # Materialize all resolved fields even when a source profile uses a V1 default.
        settings = ProfileSettings(
            mode=resolved.mode,
            max_risk=resolved.max_risk,
            modules=resolved.modules,
            limits=ExecutionLimits(
                request_budget=resolved.limits.request_budget,
                task_request_budget=resolved.limits.task_request_budget,
                max_concurrency=resolved.limits.max_concurrency,
            ),
        )
        modules = tuple(
            PinnedModule.from_contract(self._registry.execution_contract(selection.module_id))
            for selection in settings.modules
        )
        for module in modules:
            self._registry.get(module.module_id).validate_authentication_selection(
                authentication_ids
            )
        scope = TargetScope(target, project.status, await repository.rules(target))
        endpoints = await repository.approved_endpoints(owner, endpoint_ids)
        if len(endpoints) != len(endpoint_ids) or any(
            not endpoint_scope(scope, endpoint.route).allowed for endpoint in endpoints
        ):
            raise InputError(
                "Plan endpoints must belong to this target, be approved, and be in scope."
            )
        authentication = await repository.authentication_references(owner, authentication_ids)
        if len(authentication) != len(authentication_ids):
            raise InputError("Plan authentication references must belong to this target.")
        return ResolvedPlan(
            project_id=project.id,
            target_id=target.id,
            scope=ScopeSnapshot.capture(scope),
            configuration=ScanSnapshot(
                format_version=2,
                profile_name=profile.name,
                custom_profile_id=profile_id,
                settings=settings,
                modules=modules,
                endpoint_ids=endpoint_ids,
                authentication_ids=authentication_ids,
                references=SnapshotReferences(
                    source=ProfileSourcePin(
                        kind="custom" if isinstance(profile, CustomProfile) else "builtin",
                        revision=profile.updated_at if isinstance(profile, CustomProfile) else None,
                        definition_digest=definition_digest,
                    ),
                    target_status=Status.ACTIVE,
                    endpoints=tuple(
                        EndpointIdentityPin(
                            id=endpoint.id,
                            method=endpoint.route.method,
                            path=endpoint.route.path,
                            approval=ReviewStatus.APPROVED,
                        )
                        for endpoint in endpoints
                    ),
                    authentication=authentication,
                ),
                ceilings=ExecutionCeilings.capture(settings),
            ),
        )

    async def create_scan_from_plan(
        self,
        plan: ResolvedPlan,
        *,
        confirmed_digest: str,
        acknowledge_active: bool = False,
        explicit_flag: bool = False,
    ) -> Scan:
        """Accept a reviewed digest from an application or explicit authorization flag."""
        method = (
            ConfirmationMethod.EXPLICIT_FLAG
            if explicit_flag is True
            else ConfirmationMethod.APPLICATION
        )
        return await self._accept_plan(plan, confirmed_digest, acknowledge_active, method)

    async def confirm_plan_interactively(
        self,
        plan: ResolvedPlan,
        review: Callable[[ResolvedPlan], Awaitable[str | None]],
    ) -> Scan:
        """Run the operator review outside a transaction and accept its returned digest."""
        validated = self._validate_plan(plan)
        digest = await review(validated)
        if digest is None:
            raise InputError("Assessment plan was not confirmed.")
        return await self._accept_plan(
            validated,
            digest,
            validated.configuration.settings.mode == Mode.ACTIVE,
            ConfirmationMethod.INTERACTIVE,
        )

    @staticmethod
    def _validate_plan(plan: ResolvedPlan) -> ResolvedPlan:
        try:
            return ResolvedPlan.model_validate(plan)
        except ValidationError:
            raise InputError(
                "The assessment plan is invalid. Resolve and review it again."
            ) from None

    async def _accept_plan(
        self,
        plan: ResolvedPlan,
        confirmed_digest: str,
        acknowledge_active: bool,
        method: ConfirmationMethod,
    ) -> Scan:
        reviewed = self._validate_plan(plan)
        digest = reviewed.digest()
        if digest != confirmed_digest:
            raise InputError("Confirmation does not match the reviewed assessment plan digest.")
        config = reviewed.configuration
        if (config.settings.mode == Mode.ACTIVE) != (acknowledge_active is True):
            raise InputError("An active-only acknowledgment is required for active scan plans.")
        async with self._project_operation(write=True) as (repository, project):
            if project.id != reviewed.project_id:
                raise StalePlan()
            try:
                current = await self._resolve_plan(
                    repository,
                    project,
                    reviewed.target_id,
                    config.profile_name if config.custom_profile_id is None else None,
                    config.custom_profile_id,
                    config.endpoint_ids,
                    config.authentication_ids,
                )
            except (ValueError, InputError):
                raise StalePlan() from None
            if current != reviewed:
                raise StalePlan()
            now = datetime.now(UTC)
            scan = Scan(
                uuid4(),
                TargetContext(reviewed.project_id, reviewed.target_id),
                config.custom_profile_id,
                config,
                AuthorizationSnapshot(
                    scope=reviewed.scope,
                    actor_uid=os.getuid(),
                    active_acknowledged_at=now if acknowledge_active else None,
                    receipt=AuthorizationReceipt(
                        version=1,
                        method=method,
                        plan_digest=digest,
                        accepted_at=now,
                    ),
                ),
                now,
            )
            await repository._insert_accepted_plan(scan)
            return scan

    async def create_scan(
        self,
        target_id: UUID,
        *,
        builtin: str | None = None,
        profile_id: UUID | None = None,
        endpoint_ids: tuple[UUID, ...] = (),
        authentication_ids: tuple[UUID, ...] = (),
        acknowledge_active: bool = False,
    ) -> Scan:
        if (builtin is None) == (profile_id is None):
            raise InputError("Select exactly one built-in or custom assessment profile.")
        async with self._project_operation(active=True) as (repository, project):
            target = await self._target(repository, project, target_id, active=True)
            owner = TargetContext(project.id, target.id)
            profile = (
                await repository.profile(project.id, profile_id)
                if profile_id is not None
                else builtin_profile(builtin or "")
            )
            snapshot = ScanSnapshot.capture(
                profile.name,
                profile_id,
                profile.settings,
                self._registry,
                endpoint_ids,
                authentication_ids,
            )
            if (snapshot.settings.mode == Mode.ACTIVE) != (acknowledge_active is True):
                raise InputError("An active-only acknowledgment is required for active scan plans.")
            scope = TargetScope(target, project.status, await repository.rules(target))
            endpoints = await repository.approved_endpoints(owner, snapshot.endpoint_ids)
            if len(endpoints) != len(snapshot.endpoint_ids) or any(
                not endpoint_scope(scope, endpoint.route).allowed for endpoint in endpoints
            ):
                raise InputError(
                    "Scan endpoints must belong to this target, be approved, and be in scope."
                )
            for selection in snapshot.settings.modules:
                self._registry.selected_endpoints(
                    selection.module_id, selection.configuration, endpoints
                )
            await repository.validate_authentication_selection(owner, snapshot.authentication_ids)
            now = datetime.now(UTC)
            scan = Scan(
                uuid4(),
                owner,
                profile_id,
                snapshot,
                AuthorizationSnapshot(
                    scope=ScopeSnapshot.capture(scope),
                    actor_uid=os.getuid(),
                    active_acknowledged_at=now if acknowledge_active else None,
                ),
                now,
            )
            await repository.create_scan(scan)
            return scan

    async def scan(self, target_id: UUID, scan_id: UUID) -> Scan:
        async with self._target_operation(target_id) as (repository, owner):
            return await repository.scan(owner, scan_id)

    async def scans(self, target_id: UUID) -> list[Scan]:
        async with self._target_operation(target_id) as (repository, owner):
            return await repository.scans(owner)

    async def transition_scan(
        self, target_id: UUID, scan_id: UUID, status: ScanStatus, *, error: ErrorCode | None = None
    ) -> Scan:
        async with self._target_operation(target_id, active=True) as (repository, owner):
            return await repository.transition_scan(owner, scan_id, status, error)

    async def create_task(
        self, target_id: UUID, scan_id: UUID, module_id: str, *, endpoint_id: UUID | None = None
    ) -> ScanTask:
        async with self._target_operation(target_id, active=True) as (repository, owner):
            return await repository.create_task(owner, scan_id, module_id, endpoint_id)

    async def task(self, target_id: UUID, scan_id: UUID, task_id: UUID) -> ScanTask:
        async with self._target_operation(target_id) as (repository, owner):
            return await repository.task(await repository.scan(owner, scan_id), task_id)

    async def tasks(self, target_id: UUID, scan_id: UUID) -> list[ScanTask]:
        async with self._target_operation(target_id) as (repository, owner):
            return await repository.tasks(await repository.scan(owner, scan_id))

    async def transition_task(
        self,
        target_id: UUID,
        scan_id: UUID,
        task_id: UUID,
        status: TaskStatus,
        *,
        error: ErrorCode | None = None,
    ) -> ScanTask:
        async with self._target_operation(target_id, active=True) as (repository, owner):
            return await repository.transition_task(owner, scan_id, task_id, status, error)

    async def create_check(
        self, target_id: UUID, scan_id: UUID, task_id: UUID, observation: CheckObservation
    ) -> CheckExecution:
        async with self._target_operation(target_id, active=True) as (repository, owner):
            validated = CheckObservation.model_validate_json(observation.model_dump_json())
            return await repository.create_check(owner, scan_id, task_id, validated)

    async def check(
        self, target_id: UUID, scan_id: UUID, task_id: UUID, key: str
    ) -> CheckExecution:
        async with self._target_operation(target_id) as (repository, owner):
            task = await repository.task(await repository.scan(owner, scan_id), task_id)
            return await repository.check(task, key)

    async def checks(self, target_id: UUID, scan_id: UUID, task_id: UUID) -> list[CheckExecution]:
        async with self._target_operation(target_id) as (repository, owner):
            task = await repository.task(await repository.scan(owner, scan_id), task_id)
            return await repository.checks(task)
