"""Bounded assessment execution using short fenced transactions."""

import asyncio
import sys
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass
from time import monotonic
from uuid import UUID, uuid4

from apimap.application.assessment import Assessment
from apimap.application.authentication import Authentication, _identity
from apimap.domain.assessment.execution import (
    BudgetExhausted,
    ExecutionCancelled,
    ExecutionDenied,
    ExecutionOptions,
    HTTPExecutionError,
    LeaseLost,
)
from apimap.domain.assessment.modules import (
    ApprovedEndpoint,
    Capability,
    ResponseMetadata,
    TaskKind,
)
from apimap.domain.assessment.scans import (
    CheckObservation,
    ErrorCode,
    ExecutionContext,
    Scan,
    ScanSnapshot,
    ScanStatus,
    ScanTask,
    ScopeSnapshot,
    TaskStatus,
)
from apimap.domain.catalog import TargetContext
from apimap.domain.endpoints import Method, endpoint_scope
from apimap.domain.scope import TargetScope
from apimap.domain.urls import parse_url
from apimap.infrastructure.credential_crypto import require_key, unseal
from apimap.infrastructure.database.auth_repository import auth_transaction
from apimap.infrastructure.database.execution_repository import (
    ExecutionRepository,
    execution_transaction,
)
from apimap.infrastructure.http_transport import (
    AuthenticationResponse,
    HTTPTransport,
    TransportLimits,
    TransportResponse,
)
from apimap.shared.exceptions import DatabaseError, InputError

_DEFAULT_OPTIONS = ExecutionOptions()


class _ExecutionStop:
    """Publish a heartbeat failure before waking cooperative execution paths."""

    def __init__(self) -> None:
        self._event = asyncio.Event()
        self._failure: Exception | None = None

    def is_set(self) -> bool:
        return self._event.is_set()

    def fail(self, error: Exception) -> None:
        if self._failure is None:
            self._failure = error
        self._event.set()

    def shutdown(self) -> None:
        self._event.set()

    def check(self) -> None:
        if self._failure is not None:
            raise self._failure
        if self._event.is_set():
            raise asyncio.CancelledError


class _Collector:
    def __init__(self, task: ScanTask, completed: tuple[str, ...]) -> None:
        self.task = task
        self.completed = set(completed)
        self.pending: dict[str, CheckObservation] = {}

    def add(self, observation: CheckObservation) -> None:
        validated = CheckObservation.model_validate_json(observation.model_dump_json())
        if validated.check_key not in self.task.module.checks:
            raise ValueError("The module emitted an undeclared check.")
        if validated.check_key in self.completed:
            return
        previous = self.pending.get(validated.check_key)
        if previous is not None and previous != validated:
            raise ValueError("The module emitted conflicting check outcomes.")
        self.pending[validated.check_key] = validated


@dataclass
class _Budget:
    _remaining: int

    @property
    def remaining(self) -> int:
        return self._remaining


@dataclass(frozen=True)
class _Cancellation:
    _is_set: Callable[[], bool]

    def is_set(self) -> bool:
        return self._is_set()


class _Pacing:
    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._next = 0.0

    async def wait(self) -> None:
        async with self._lock:
            await asyncio.sleep(max(0, self._next - monotonic()))
            self._next = monotonic() + 0.25


class _HTTP:
    def __init__(
        self,
        request: Callable[[UUID, UUID | None, bool], Awaitable[ResponseMetadata]],
        slots: asyncio.Semaphore,
    ) -> None:
        self._request = request
        self._slots = slots

    async def get(
        self, endpoint_id: UUID, *, authentication_id: UUID | None = None
    ) -> ResponseMetadata:
        async with self._slots:
            return await self._request(endpoint_id, authentication_id, False)

    async def options(
        self, endpoint_id: UUID, *, authentication_id: UUID | None = None
    ) -> ResponseMetadata:
        async with self._slots:
            return await self._request(endpoint_id, authentication_id, True)


class _HTTPAdapter:
    def __init__(
        self,
        engine: "AssessmentExecutor",
        scan: Scan,
        task: ScanTask,
        endpoints: tuple[ApprovedEndpoint, ...],
        token: UUID,
        cancel: _ExecutionStop,
        budget: _Budget,
        pacing: _Pacing,
    ) -> None:
        self.engine, self.scan, self.task = engine, scan, task
        self.endpoints, self.token, self.cancel, self.budget = endpoints, token, cancel, budget
        self.pacing = pacing

    async def get(
        self,
        endpoint_id: UUID,
        *,
        authentication_id: UUID | None = None,
        options: bool = False,
    ) -> ResponseMetadata:
        self.cancel.check()
        declaration = self.engine._registry.get(self.task.module.module_id)
        if Capability.SAFE_HTTP not in declaration.capabilities:
            raise ExecutionDenied("This module has no HTTP capability.")
        endpoint = next(
            (endpoint for endpoint in self.endpoints if endpoint.id == endpoint_id), None
        )
        if endpoint is None or (
            self.task.endpoint_id is not None and self.task.endpoint_id != endpoint_id
        ):
            raise ExecutionDenied("The endpoint is outside the task selection.")
        if endpoint.route.method != Method.GET or "{" in endpoint.route.path:
            raise ExecutionDenied("Assessment HTTP currently requires a concrete GET endpoint.")
        if authentication_id is not None and (
            Capability.SELECTED_AUTHENTICATION not in declaration.capabilities
            or authentication_id not in self.scan.configuration.authentication_ids
        ):
            raise ExecutionDenied(
                "The authentication reference is outside this module's selection."
            )

        async def admit() -> None:
            await self.pacing.wait()
            self.cancel.check()
            async with self.engine._transaction(
                self.scan.owner, self.token, self.cancel
            ) as repository:
                await self.engine._validate(repository, self.scan, self.token)
                scan_left, task_left = await repository.reserve_request(
                    self.scan.owner, self.scan.id, self.task.id
                )
                self.budget._remaining = min(scan_left, task_left)

        profile_revision = None
        credentials = None
        if authentication_id is not None:
            async with auth_transaction(self.engine._options) as repository:
                auth = Authentication(self.engine._paths, self.engine._options)
                project = await auth._project(repository, self.scan.owner.project_id, active=True)
                profile = await auth._profile(
                    repository, project, str(authentication_id), str(self.scan.owner.target_id)
                )
                profile_revision = profile.updated_at
                credentials = unseal(
                    require_key(self.engine._paths),
                    _identity(profile),
                    await repository.encrypted(profile),
                )

        async def load_scope(owner: TargetContext) -> TargetScope:
            async with self.engine._transaction(owner, self.token, self.cancel) as repository:
                scope, _ = await self.engine._validate(repository, self.scan, self.token)
            if authentication_id is not None:
                async with auth_transaction(self.engine._options) as auth_repository:
                    auth = Authentication(self.engine._paths, self.engine._options)
                    project = await auth._project(auth_repository, owner.project_id, active=True)
                    current = await auth._profile(
                        auth_repository, project, str(authentication_id), str(owner.target_id)
                    )
                    if current.updated_at != profile_revision:
                        raise ExecutionDenied(
                            "The authentication profile changed during the request."
                        )
            return scope

        transport = HTTPTransport(
            load_scope,
            limits=TransportLimits(request_budget=4, max_concurrency=1),
            admit_request=admit,
            inspect_headers=True,
            allow_url=lambda target, url: url.origin == target.root.origin,
        )
        url = self.scan.authorization.scope.root

        url = parse_url(url).origin + endpoint.route.path
        response: TransportResponse | AuthenticationResponse
        if options:
            response = await transport.options(self.scan.owner, url, credentials=credentials)
        elif credentials is None:
            response = await transport.get(self.scan.owner, url)
        else:
            response = await transport.get_authenticated(self.scan.owner, url, credentials)
        if response.error is not None or response.status is None:
            raise HTTPExecutionError(
                "The centralized HTTP transport rejected or failed the request."
            )
        final_url = parse_url(response.final_url) if response.final_url else None
        return ResponseMetadata(
            response.status,
            tuple(
                (key, value)
                for key, value in response.headers
                if key.lower()
                in {
                    "allow",
                    "strict-transport-security",
                    "content-security-policy",
                    "x-content-type-options",
                    "referrer-policy",
                    "permissions-policy",
                }
            ),
            response.content_type,
            final_url is not None and final_url.scheme == "https",
            final_url is not None and not final_url.is_ip,
            response.redirected,
        )


class AssessmentExecutor(Assessment):
    """An invocation owns one token and a bounded set of asyncio workers."""

    @asynccontextmanager
    async def _transaction(
        self, owner: TargetContext, token: UUID | None, cancel: _ExecutionStop | None = None
    ) -> AsyncIterator[ExecutionRepository]:
        async with execution_transaction(self._options, token) as repository:
            await self._project(repository, owner.project_id)
            if cancel is not None:
                cancel.check()
            yield repository
            if cancel is not None:
                cancel.check()

    async def _validate(
        self, repository: ExecutionRepository, scan: Scan, token: UUID
    ) -> tuple[TargetScope, tuple[ApprovedEndpoint, ...]]:
        await repository.control(scan.owner, scan.id)
        project = await self._project(repository, scan.owner.project_id, active=True)
        target = await self._target(repository, project, scan.owner.target_id, active=True)
        scope = TargetScope(target, project.status, await repository.rules(target))
        if ScopeSnapshot.capture(scope) != scan.authorization.scope:
            raise ExecutionDenied("The target scope changed. Create a newly authorized scan.")
        configuration = scan.configuration
        current = ScanSnapshot.capture(
            configuration.profile_name,
            configuration.custom_profile_id,
            configuration.settings,
            self._registry,
            configuration.endpoint_ids,
            configuration.authentication_ids,
        )
        # Old plans lack the prerequisite pin. Capture above still enforces the
        # live declaration; compare a temporary projection without rewriting history.
        comparable = configuration.model_copy(
            update={
                "modules": tuple(
                    module
                    if module.requires_authentication is not None
                    else module.model_copy(
                        update={
                            "requires_authentication": self._registry.get(
                                module.module_id
                            ).requires_authentication
                        }
                    )
                    for module in configuration.modules
                )
            }
        )
        if current != comparable:
            raise ExecutionDenied("A pinned module version, declaration, or configuration changed.")
        endpoints = await repository.approved_endpoints(scan.owner, configuration.endpoint_ids)
        if len(endpoints) != len(configuration.endpoint_ids) or any(
            not endpoint_scope(scope, endpoint.route).allowed for endpoint in endpoints
        ):
            raise ExecutionDenied(
                "A selected endpoint is unavailable, unapproved, or outside scope."
            )
        for selection in configuration.settings.modules:
            self._registry.selected_endpoints(
                selection.module_id, selection.configuration, endpoints
            )
        await repository.validate_authentication_selection(
            scan.owner, configuration.authentication_ids
        )
        return scope, endpoints

    async def cancel(self, target_id: UUID, scan_id: UUID, *, revoke: bool = False) -> None:
        scan = await self.scan(target_id, scan_id)
        async with self._transaction(scan.owner, None) as repository:
            await repository.request_stop(scan.owner, scan_id, revoke=revoke)

    async def _finish(
        self, scan: Scan, token: UUID, status: ScanStatus, error: ErrorCode | None = None
    ) -> None:
        async with self._transaction(scan.owner, token) as repository:
            current = await repository.scan(scan.owner, scan.id, lock=True)
            if current.status == ScanStatus.INTERRUPTED:
                current = await repository.resume(scan.owner, scan.id)
            if current.status == ScanStatus.RUNNING:
                for task in await repository.tasks(current):
                    if task.status in (TaskStatus.PENDING, TaskStatus.RUNNING):
                        await repository.transition_task(
                            scan.owner, scan.id, task.id, TaskStatus.SKIPPED, None
                        )
            await repository.transition_scan(scan.owner, scan.id, status, error)

    async def execute(
        self,
        target_id: UUID,
        scan_id: UUID,
        *,
        resume: bool = False,
        options: ExecutionOptions = _DEFAULT_OPTIONS,
    ) -> Scan:
        scan = await self.scan(target_id, scan_id)
        eligible = (
            (ScanStatus.INTERRUPTED, ScanStatus.RUNNING, ScanStatus.QUEUED)
            if resume
            else (
                ScanStatus.CREATED,
                ScanStatus.QUEUED,
            )
        )
        if scan.status not in eligible:
            raise InputError("This scan is ineligible for the requested execution operation.")
        token = uuid4()
        async with self._transaction(scan.owner, token) as repository:
            await repository.acquire(scan.owner, scan.id, options.lease_seconds)
        cancel = _ExecutionStop()
        heartbeat: asyncio.Task[None] | None = None
        work: asyncio.Task[None] | None = None
        try:
            async with self._transaction(scan.owner, token) as repository:
                if resume:
                    scan = await repository.recover(scan.owner, scan.id)
                await self._validate(repository, scan, token)
                if resume:
                    scan = await repository.resume(scan.owner, scan.id)
                else:
                    if scan.status == ScanStatus.CREATED:
                        scan = await repository.transition_scan(
                            scan.owner, scan.id, ScanStatus.QUEUED, None
                        )
                    scan = await repository.transition_scan(
                        scan.owner, scan.id, ScanStatus.RUNNING, None
                    )
            heartbeat = asyncio.create_task(self._heartbeat(scan, token, cancel, options))
            work = asyncio.create_task(self._schedule(scan, token, cancel, options))
            done, _ = await asyncio.wait((heartbeat, work), return_when=asyncio.FIRST_COMPLETED)
            if heartbeat in done:
                await heartbeat
            await work
            async with self._transaction(scan.owner, token, cancel) as repository:
                await self._validate(repository, scan, token)
                await repository.transition_scan(scan.owner, scan.id, ScanStatus.COMPLETED, None)
        except asyncio.CancelledError:
            cancel.shutdown()
            if work is not None:
                work.cancel()
                await asyncio.gather(work, return_exceptions=True)
            with suppress(InputError, DatabaseError):
                await self.cancel(target_id, scan_id)
                await self._finish(scan, token, ScanStatus.CANCELLED)
            raise
        except LeaseLost:
            raise
        except ExecutionCancelled:
            cancel.shutdown()
            if work is not None:
                work.cancel()
                await asyncio.gather(work, return_exceptions=True)
            await self._finish(scan, token, ScanStatus.CANCELLED)
        except (InputError, ValueError):
            cancel.shutdown()
            if work is not None:
                work.cancel()
                await asyncio.gather(work, return_exceptions=True)
            await self._finish(scan, token, ScanStatus.FAILED, ErrorCode.POLICY)
            raise ExecutionDenied(
                "Assessment execution failed current authorization or policy."
            ) from None
        finally:
            failure = sys.exception()
            cancel.shutdown()
            for background in (work, heartbeat):
                if background is not None:
                    background.cancel()
                    await asyncio.gather(background, return_exceptions=True)
            try:
                async with self._transaction(scan.owner, token) as repository:
                    await repository.release(scan.owner, scan.id)
            except LeaseLost:
                pass
            except DatabaseError:
                if failure is None:
                    raise
        return await self.scan(target_id, scan_id)

    async def _heartbeat(
        self, scan: Scan, token: UUID, cancel: _ExecutionStop, options: ExecutionOptions
    ) -> None:
        try:
            while True:
                await asyncio.sleep(options.heartbeat_seconds)
                async with self._transaction(scan.owner, token) as repository:
                    await repository.heartbeat(scan.owner, scan.id, options.lease_seconds)
        except Exception as error:
            cancel.fail(error)
            raise

    async def _schedule(
        self, scan: Scan, token: UUID, cancel: _ExecutionStop, options: ExecutionOptions
    ) -> None:
        async with self._transaction(scan.owner, token, cancel) as repository:
            _, endpoints = await self._validate(repository, scan, token)
        for module in scan.configuration.modules:
            selection = next(
                selection
                for selection in scan.configuration.settings.modules
                if selection.module_id == module.module_id
            )
            selected_ids = self._registry.selected_endpoints(
                module.module_id, selection.configuration, endpoints
            )
            subjects: tuple[UUID | None, ...] = ()
            if TaskKind.TARGET in module.task_kinds:
                subjects += (None,)
            if TaskKind.ENDPOINT in module.task_kinds:
                subjects += selected_ids
            for endpoint in subjects:
                cancel.check()
                async with self._transaction(scan.owner, token, cancel) as repository:
                    await repository.control(scan.owner, scan.id)
                    await repository.create_task(scan.owner, scan.id, module.module_id, endpoint)
        async with self._transaction(scan.owner, token, cancel) as repository:
            tasks = iter(await repository.tasks(scan))

        concurrency = min(
            options.max_concurrency, scan.configuration.settings.limits.max_concurrency
        )
        http_slots = asyncio.Semaphore(concurrency)
        pacing = _Pacing()

        async def worker() -> None:
            for task in tasks:
                cancel.check()
                if task.status == TaskStatus.PENDING:
                    await self._run_task(scan, task, token, cancel, http_slots, pacing)

        workers = [
            asyncio.create_task(worker())
            for _ in range(
                min(options.max_concurrency, scan.configuration.settings.limits.max_concurrency)
            )
        ]
        try:
            await asyncio.gather(*workers)
        finally:
            for background in workers:
                background.cancel()
            await asyncio.gather(*workers, return_exceptions=True)

    async def _run_task(
        self,
        scan: Scan,
        task: ScanTask,
        token: UUID,
        cancel: _ExecutionStop,
        http_slots: asyncio.Semaphore,
        pacing: _Pacing,
    ) -> None:
        async with self._transaction(scan.owner, token, cancel) as repository:
            _, endpoints = await self._validate(repository, scan, token)
            task = await repository.transition_task(
                scan.owner, scan.id, task.id, TaskStatus.RUNNING, None
            )
            checks = await repository.checks(task)
        completed = tuple(check.observation.check_key for check in checks)
        collector = _Collector(task, completed)
        declaration = self._registry.get(task.module.module_id)
        permitted = endpoints if Capability.APPROVED_ENDPOINTS in declaration.capabilities else ()
        auth_ids = (
            scan.configuration.authentication_ids
            if (Capability.SELECTED_AUTHENTICATION in declaration.capabilities)
            else ()
        )
        budget = _Budget(
            min(
                scan.configuration.settings.limits.request_budget,
                scan.configuration.settings.limits.task_request_budget,
            )
        )
        adapter = _HTTPAdapter(self, scan, task, endpoints, token, cancel, budget, pacing)

        async def request(
            endpoint_id: UUID, authentication_id: UUID | None, options: bool
        ) -> ResponseMetadata:
            return await adapter.get(
                endpoint_id, authentication_id=authentication_id, options=options
            )

        http = _HTTP(request, http_slots)
        selection = next(
            selection
            for selection in scan.configuration.settings.modules
            if selection.module_id == task.module.module_id
        )
        context = ExecutionContext(
            scan.owner,
            scan.authorization.scope,
            permitted,
            next((endpoint for endpoint in permitted if endpoint.id == task.endpoint_id), None),
            selection.configuration,
            auth_ids,
            http,
            budget,
            _Cancellation(cancel.is_set),
            collector,
            completed,
        )
        module_task = asyncio.create_task(
            self._registry.implementation(task.module.module_id).execute(context)
        )
        error = None
        try:
            while True:
                done, _ = await asyncio.wait((module_task,), timeout=0.05)
                cancel.check()
                async with self._transaction(scan.owner, token, cancel) as repository:
                    await repository.control(scan.owner, scan.id)
                    for key, observation in tuple(collector.pending.items()):
                        await repository.create_check(scan.owner, scan.id, task.id, observation)
                        collector.completed.add(key)
                        del collector.pending[key]
                if done:
                    await module_task
                    break
        except (LeaseLost, ExecutionCancelled, DatabaseError):
            raise
        except BudgetExhausted:
            error = ErrorCode.BUDGET
        except HTTPExecutionError:
            error = ErrorCode.TRANSPORT
        except Exception:
            cancel.check()
            error = ErrorCode.INTERNAL
        finally:
            module_task.cancel()
            await asyncio.gather(module_task, return_exceptions=True)
        async with self._transaction(scan.owner, token, cancel) as repository:
            await repository.control(scan.owner, scan.id)
            await repository.transition_task(
                scan.owner,
                scan.id,
                task.id,
                TaskStatus.FAILED if error else TaskStatus.COMPLETED,
                error,
            )
