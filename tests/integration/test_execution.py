"""Real PostgreSQL leases, scheduler fencing, cancellation, and recovery."""

import asyncio
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID, uuid4

import pytest
from sqlalchemy.engine import URL
from test_assessment import AssessmentSetup
from test_assessment import setup as setup
from test_postgres import _connect
from test_postgres import postgres_url as postgres_url

import apimap.application.assessment_execution as execution
from apimap.application.assessment_execution import AssessmentExecutor
from apimap.domain.assessment.execution import (
    BudgetExhausted,
    ExecutionDenied,
    ExecutionOptions,
    LeaseLost,
    LeaseUnavailable,
)
from apimap.domain.assessment.legacy_contracts import LegacyContract, legacy_contract
from apimap.domain.assessment.modules import Capability, ModuleDeclaration, ModuleRegistry, TaskKind
from apimap.domain.assessment.scans import (
    CheckObservation,
    CheckResult,
    ExecutionContext,
    Outcome,
    ResultReason,
    ScanStatus,
    TaskStatus,
)
from apimap.infrastructure.database.execution_repository import execution_transaction
from apimap.infrastructure.database.session import DatabaseOptions
from apimap.infrastructure.workspace import resolve_workspace
from apimap.shared.exceptions import InputError

pytestmark = pytest.mark.postgres
OPTIONS = ExecutionOptions(lease_seconds=3, heartbeat_seconds=0.1, max_concurrency=2)
_FIXTURE_CATALOG: dict[tuple[str, str], LegacyContract] = {}


@pytest.fixture(autouse=True)
def fixture_historical_contracts(monkeypatch: pytest.MonkeyPatch) -> Iterable[None]:
    """Treat the test-only scheduler module's original declaration as a released fixture."""

    def get(module_id: str, version: str) -> LegacyContract | None:
        return _FIXTURE_CATALOG.get((module_id, version)) or legacy_contract(module_id, version)

    monkeypatch.setattr(execution, "legacy_contract", get)
    yield
    _FIXTURE_CATALOG.clear()


@dataclass
class Module:
    declaration: ModuleDeclaration
    calls: int = 0
    active: int = 0
    maximum: int = 0
    block: bool = False

    def __post_init__(self) -> None:
        contract = self.declaration.execution_contract()
        _FIXTURE_CATALOG.setdefault(
            (contract.module_id, contract.version),
            LegacyContract("test-fixture", __file__, contract),
        )

    async def execute(self, context: ExecutionContext) -> None:
        self.calls += 1
        self.active += 1
        self.maximum = max(self.maximum, self.active)
        try:
            if self.block:
                await asyncio.Event().wait()
            await asyncio.sleep(0.02)
            now = datetime.now(UTC)
            context.results.add(
                CheckObservation(
                    check_key="example-check",
                    status=Outcome.PASSED,
                    result=CheckResult(reason=ResultReason.EXPECTATION_MET),
                    started_at=now,
                    completed_at=now,
                )
            )
        finally:
            self.active -= 1


def executor(setup: AssessmentSetup, url: URL, module: Module) -> AssessmentExecutor:
    return AssessmentExecutor(
        resolve_workspace(),
        DatabaseOptions(url, 5, 2, 0),
        "assessment",
        registry=ModuleRegistry((module,)),
    )


def test_lease_ownership_heartbeat_takeover_and_fencing(
    setup: AssessmentSetup, postgres_url: URL
) -> None:
    async def exercise() -> None:
        scan = await setup.service.create_scan(setup.target_id, builtin="safe")
        options = DatabaseOptions(postgres_url, 5, 2, 0)
        first, second = uuid4(), uuid4()
        async with execution_transaction(options, first) as repo:
            await repo.acquire(scan.owner, scan.id, 30)
        with _connect(postgres_url) as db:
            before = db.execute(
                "SELECT expires_at FROM scan_executions WHERE scan_id=%s", (scan.id,)
            ).fetchone()
        async with execution_transaction(options, first) as repo:
            await repo.heartbeat(scan.owner, scan.id, 60)
        with _connect(postgres_url) as db:
            after = db.execute(
                "SELECT expires_at FROM scan_executions WHERE scan_id=%s", (scan.id,)
            ).fetchone()
            assert after is not None and before is not None
            assert isinstance(after[0], datetime) and isinstance(before[0], datetime)
            assert after[0] > before[0]
        with pytest.raises(LeaseUnavailable):
            async with execution_transaction(options, second) as repo:
                await repo.acquire(scan.owner, scan.id, 30)
        for action in ("heartbeat", "release"):
            with pytest.raises(LeaseLost):
                async with execution_transaction(options, second) as repo:
                    if action == "heartbeat":
                        await repo.heartbeat(scan.owner, scan.id, 30)
                    else:
                        await repo.release(scan.owner, scan.id)
        with _connect(postgres_url) as db:
            db.execute(
                "UPDATE scan_executions SET acquired_at=now()-interval '3 minutes', "
                "heartbeat_at=now()-interval '2 minutes', expires_at=now()-interval '1 minute' "
                "WHERE scan_id=%s",
                (scan.id,),
            )
        async with execution_transaction(options, second) as repo:
            await repo.acquire(scan.owner, scan.id, 30)
        for action in ("heartbeat", "release", "write"):
            with pytest.raises(LeaseLost):
                async with execution_transaction(options, first) as repo:
                    if action == "heartbeat":
                        await repo.heartbeat(scan.owner, scan.id, 30)
                    elif action == "release":
                        await repo.release(scan.owner, scan.id)
                    else:
                        await repo.transition_scan(scan.owner, scan.id, ScanStatus.QUEUED, None)
        with pytest.raises(LeaseLost):
            await setup.service.transition_scan(setup.target_id, scan.id, ScanStatus.QUEUED)
        async with execution_transaction(options, second) as repo:
            await repo.release(scan.owner, scan.id)

    asyncio.run(exercise())


def test_concurrent_acquisition_has_exactly_one_owner(
    setup: AssessmentSetup, postgres_url: URL
) -> None:
    async def exercise() -> None:
        scan = await setup.service.create_scan(setup.target_id, builtin="safe")

        async def acquire(token: UUID) -> bool:
            try:
                async with execution_transaction(
                    DatabaseOptions(postgres_url, 5, 1, 0), token
                ) as repo:
                    await repo.acquire(scan.owner, scan.id, 30)
                return True
            except LeaseUnavailable:
                return False

        assert sorted(await asyncio.gather(acquire(uuid4()), acquire(uuid4()))) == [False, True]

    asyncio.run(exercise())


def test_execution_creates_tasks_and_records_checks(
    setup: AssessmentSetup, postgres_url: URL
) -> None:
    async def exercise() -> None:
        definition = setup.service._registry.get("example-module")
        module = Module(definition)
        service = executor(setup, postgres_url, module)
        profile = await service.create_profile(setup.definition)
        scan = await service.create_scan(
            setup.target_id, profile_id=profile.id, endpoint_ids=(setup.endpoint_id,)
        )
        result = await service.execute(setup.target_id, scan.id, options=OPTIONS)
        assert result.status == ScanStatus.COMPLETED and module.calls == 2
        assert module.maximum == 1  # safe preset captures concurrency one
        for task in await service.tasks(setup.target_id, scan.id):
            assert task.status == TaskStatus.COMPLETED
            assert len(await service.checks(setup.target_id, scan.id, task.id)) == 1
        with pytest.raises(InputError):
            await service.execute(setup.target_id, scan.id, resume=True)

    asyncio.run(exercise())


@pytest.mark.parametrize("resuming", [False, True])
@pytest.mark.parametrize("change", ["expired", "revoked", "scope", "approval", "auth", "version"])
def test_execution_revalidates_policy(
    setup: AssessmentSetup, postgres_url: URL, change: str, resuming: bool
) -> None:
    async def exercise() -> None:
        module = Module(setup.service._registry.get("example-module"))
        service = executor(setup, postgres_url, module)
        profile = await service.create_profile(setup.definition)
        auth_id = uuid4()
        if change == "auth":
            with _connect(postgres_url) as db:
                db.execute(
                    "INSERT INTO auth_profiles(id, project_id, target_id, name, method) "
                    "VALUES (%s,%s,%s,'fixture','bearer')",
                    (auth_id, setup.project_id, setup.target_id),
                )
        scan = await service.create_scan(
            setup.target_id,
            profile_id=profile.id,
            endpoint_ids=(setup.endpoint_id,),
            authentication_ids=(auth_id,) if change == "auth" else (),
        )
        if resuming:
            await service.transition_scan(setup.target_id, scan.id, ScanStatus.QUEUED)
            await service.transition_scan(setup.target_id, scan.id, ScanStatus.RUNNING)
        with _connect(postgres_url) as db:
            if change == "expired":
                db.execute("UPDATE scans SET created_at=created_at WHERE id=%s", (scan.id,))
                # Initialize control without acquiring ownership.
                async with execution_transaction(service._options) as repo:
                    await repo.request_stop(scan.owner, scan.id, revoke=True)
                db.execute(
                    "UPDATE scan_executions SET revoked_at=NULL, "
                    "authorization_expires_at=now()-interval '1 second' WHERE scan_id=%s",
                    (scan.id,),
                )
            elif change == "revoked":
                await service.cancel(setup.target_id, scan.id, revoke=True)
            elif change == "scope":
                db.execute(
                    "UPDATE targets SET include_subdomains=true WHERE id=%s", (setup.target_id,)
                )
            elif change == "approval":
                db.execute(
                    "UPDATE endpoints SET review_status='rejected' WHERE id=%s",
                    (setup.endpoint_id,),
                )
            elif change == "auth":
                db.execute("DELETE FROM auth_profiles WHERE id=%s", (auth_id,))
            else:
                module.declaration = module.declaration.model_copy(update={"version": "2.0.0"})
                service._registry = ModuleRegistry((module,))
        with pytest.raises(ExecutionDenied):
            await service.execute(setup.target_id, scan.id, resume=resuming, options=OPTIONS)
        assert module.calls == 0
        assert (await service.scan(setup.target_id, scan.id)).status == ScanStatus.FAILED

    asyncio.run(exercise())


def test_cancel_stops_running_module_and_releases_lease(
    setup: AssessmentSetup, postgres_url: URL
) -> None:
    async def exercise() -> None:
        module = Module(setup.service._registry.get("example-module"), block=True)
        service = executor(setup, postgres_url, module)
        profile = await service.create_profile(setup.definition)
        scan = await service.create_scan(setup.target_id, profile_id=profile.id)
        background = asyncio.create_task(service.execute(setup.target_id, scan.id, options=OPTIONS))
        async with asyncio.timeout(5):
            while not module.active:
                await asyncio.sleep(0.01)
            await service.cancel(setup.target_id, scan.id)
            result = await background
        assert result.status == ScanStatus.CANCELLED and module.active == 0
        with _connect(postgres_url) as db:
            assert db.execute(
                "SELECT owner_token FROM scan_executions WHERE scan_id=%s", (scan.id,)
            ).fetchone() == (None,)
        with pytest.raises(InputError):
            await service.execute(setup.target_id, scan.id, resume=True)

    asyncio.run(exercise())


def test_resume_preserves_completed_tasks_and_counts(
    setup: AssessmentSetup, postgres_url: URL
) -> None:
    async def exercise() -> None:
        module = Module(setup.service._registry.get("example-module"))
        service = executor(setup, postgres_url, module)
        profile = await service.create_profile(setup.definition)
        scan = await service.create_scan(
            setup.target_id, profile_id=profile.id, endpoint_ids=(setup.endpoint_id,)
        )
        await service.transition_scan(setup.target_id, scan.id, ScanStatus.QUEUED)
        await service.transition_scan(setup.target_id, scan.id, ScanStatus.RUNNING)
        first = await service.create_task(setup.target_id, scan.id, "example-module")
        second = await service.create_task(
            setup.target_id, scan.id, "example-module", endpoint_id=setup.endpoint_id
        )
        first = await service.transition_task(
            setup.target_id, scan.id, first.id, TaskStatus.RUNNING
        )
        now = datetime.now(UTC)
        check = await service.create_check(
            setup.target_id,
            scan.id,
            first.id,
            CheckObservation(
                check_key="example-check",
                status=Outcome.PASSED,
                result=CheckResult(reason=ResultReason.EXPECTATION_MET),
                started_at=now,
                completed_at=now,
            ),
        )
        await service.transition_task(setup.target_id, scan.id, first.id, TaskStatus.COMPLETED)
        await service.transition_task(setup.target_id, scan.id, second.id, TaskStatus.RUNNING)
        token = uuid4()
        async with execution_transaction(service._options, token) as repo:
            await repo.acquire(scan.owner, scan.id, 30)
        with _connect(postgres_url) as db:
            db.execute(
                "UPDATE scan_executions SET acquired_at=now()-interval '3 minutes', "
                "heartbeat_at=now()-interval '2 minutes', expires_at=now()-interval '1 minute' "
                "WHERE scan_id=%s",
                (scan.id,),
            )
        result = await service.execute(setup.target_id, scan.id, resume=True, options=OPTIONS)
        assert result.status == ScanStatus.COMPLETED and module.calls == 1
        assert (await service.task(setup.target_id, scan.id, second.id)).attempt_count == 2
        assert await service.check(setup.target_id, scan.id, first.id, "example-check") == check

    asyncio.run(exercise())


def test_lease_loss_cancels_work_without_finalizing(
    setup: AssessmentSetup, postgres_url: URL
) -> None:
    async def exercise() -> None:
        module = Module(setup.service._registry.get("example-module"), block=True)
        service = executor(setup, postgres_url, module)
        profile = await service.create_profile(setup.definition)
        scan = await service.create_scan(setup.target_id, profile_id=profile.id)

        def replace_owner() -> None:
            with _connect(postgres_url) as db:
                db.execute(
                    "UPDATE scan_executions SET owner_token=%s WHERE scan_id=%s", (uuid4(), scan.id)
                )

        work = asyncio.create_task(service.execute(setup.target_id, scan.id, options=OPTIONS))
        async with asyncio.timeout(5):
            while not module.active:
                await asyncio.sleep(0.01)
            # A synchronous UPDATE can wait for a heartbeat commit on this event loop.
            await asyncio.to_thread(replace_owner)
            with pytest.raises(LeaseLost):
                await work
        assert module.active == 0
        assert (await service.scan(setup.target_id, scan.id)).status == ScanStatus.RUNNING
        assert (await service.tasks(setup.target_id, scan.id))[0].status == TaskStatus.RUNNING

    asyncio.run(exercise())


def test_durable_shared_and_task_budgets(setup: AssessmentSetup, postgres_url: URL) -> None:
    async def exercise() -> None:
        service = setup.service
        settings = setup.definition.settings.model_copy(
            update={
                "limits": setup.definition.settings.limits.model_copy(
                    update={
                        "request_budget": 3,
                        "task_request_budget": 2,
                    }
                ),
            }
        )
        definition = setup.definition.model_copy(update={"settings": settings})
        profile = await service.create_profile(definition)
        scan = await service.create_scan(
            setup.target_id, profile_id=profile.id, endpoint_ids=(setup.endpoint_id,)
        )
        await service.transition_scan(setup.target_id, scan.id, ScanStatus.QUEUED)
        await service.transition_scan(setup.target_id, scan.id, ScanStatus.RUNNING)
        tasks = [
            await service.create_task(
                setup.target_id, scan.id, "example-module", endpoint_id=subject
            )
            for subject in (None, setup.endpoint_id)
        ]
        for task in tasks:
            await service.transition_task(setup.target_id, scan.id, task.id, TaskStatus.RUNNING)
        token = uuid4()
        async with execution_transaction(service._options, token) as repo:
            await repo.acquire(scan.owner, scan.id, 30)

        async def reserve(task_id: UUID) -> bool:
            try:
                async with execution_transaction(service._options, token) as repo:
                    await repo.reserve_request(scan.owner, scan.id, task_id)
                return True
            except BudgetExhausted:
                return False

        assert sum(await asyncio.gather(*(reserve(tasks[0].id) for _ in range(4)))) == 2
        assert sum(await asyncio.gather(*(reserve(tasks[1].id) for _ in range(4)))) == 1
        with _connect(postgres_url) as db:
            assert db.execute(
                "SELECT requests_used FROM scan_executions WHERE scan_id=%s", (scan.id,)
            ).fetchone() == (3,)

    asyncio.run(exercise())


def test_module_failure_is_isolated_and_concurrency_is_bounded(
    setup: AssessmentSetup, postgres_url: URL
) -> None:
    @dataclass
    class FailingModule(Module):
        async def execute(self, context: ExecutionContext) -> None:
            if context.task_endpoint is None:
                raise RuntimeError("private-module-error")
            await super().execute(context)

    async def exercise() -> None:
        module = FailingModule(
            setup.service._registry.get("example-module").model_copy(
                update={"capabilities": (Capability.APPROVED_ENDPOINTS,)}
            )
        )
        service = executor(setup, postgres_url, module)
        settings = setup.definition.settings.model_copy(
            update={
                "limits": setup.definition.settings.limits.model_copy(
                    update={"max_concurrency": 2}
                ),
            }
        )
        profile = await service.create_profile(
            setup.definition.model_copy(update={"settings": settings})
        )
        scan = await service.create_scan(
            setup.target_id, profile_id=profile.id, endpoint_ids=(setup.endpoint_id,)
        )
        result = await service.execute(setup.target_id, scan.id, options=OPTIONS)
        assert result.status == ScanStatus.COMPLETED
        statuses = {task.status for task in await service.tasks(setup.target_id, scan.id)}
        assert statuses == {TaskStatus.COMPLETED, TaskStatus.FAILED}

    asyncio.run(exercise())


def test_http_admission_bounds_requests_and_capabilities(
    setup: AssessmentSetup, postgres_url: URL, monkeypatch: pytest.MonkeyPatch
) -> None:
    from apimap.application.inventory import Inventory
    from apimap.domain.assessment.modules import Capability
    from apimap.domain.catalog import Target
    from apimap.domain.endpoints import ReviewStatus
    from apimap.domain.urls import NormalizedURL
    from apimap.infrastructure.http_transport import HTTPTransport, _Hop

    requests: list[str] = []

    async def exchange(
        transport: HTTPTransport,
        url: NormalizedURL,
        target: Target,
        headers: tuple[tuple[str, str], ...],
    ) -> _Hop:
        requests.append(url.path)
        await asyncio.sleep(0.05)
        return _Hop(status=200)

    monkeypatch.setattr(HTTPTransport, "_exchange", exchange)

    @dataclass
    class HTTPModule(Module):
        async def execute(self, context: ExecutionContext) -> None:
            self.active += 1
            self.maximum = max(self.maximum, self.active)
            try:
                endpoint = context.approved_endpoints[0].id
                with pytest.raises(ExecutionDenied):
                    await context.http.get(uuid4())
                with pytest.raises(ExecutionDenied):
                    await context.http.get(endpoint, authentication_id=uuid4())
                for _ in range(3):
                    await context.http.get(endpoint)
            finally:
                self.active -= 1

    async def exercise() -> None:
        target = await setup.catalog.create_target("loopback", "http://127.0.0.1:9/", None, False)
        with _connect(postgres_url) as db:
            db.execute("UPDATE targets SET allow_loopback=true WHERE id=%s", (target.id,))
        inventory = Inventory.from_workspace("assessment")
        endpoint = (await inventory.add("loopback", "GET", "/ready")).endpoint
        await inventory.review(endpoint.id, ReviewStatus.APPROVED)
        declaration = setup.service._registry.get("example-module").model_copy(
            update={
                "capabilities": (Capability.SAFE_HTTP, Capability.APPROVED_ENDPOINTS),
            }
        )
        module = HTTPModule(declaration)
        service = executor(setup, postgres_url, module)
        settings = setup.definition.settings.model_copy(
            update={
                "limits": setup.definition.settings.limits.model_copy(
                    update={
                        "request_budget": 3,
                        "task_request_budget": 2,
                        "max_concurrency": 2,
                    }
                ),
            }
        )
        profile = await service.create_profile(
            setup.definition.model_copy(update={"settings": settings})
        )
        scan = await service.create_scan(
            target.id, profile_id=profile.id, endpoint_ids=(endpoint.id,)
        )
        result = await service.execute(target.id, scan.id, options=OPTIONS)
        assert result.status == ScanStatus.COMPLETED
        assert module.maximum == 2 and len(requests) == 3
        tasks = await service.tasks(target.id, scan.id)
        assert all(
            task.error_code is not None and task.error_code.value == "budget" for task in tasks
        )

    asyncio.run(exercise())


def test_caller_cancellation_is_persisted_and_propagated(
    setup: AssessmentSetup, postgres_url: URL
) -> None:
    async def exercise() -> None:
        module = Module(setup.service._registry.get("example-module"), block=True)
        service = executor(setup, postgres_url, module)
        profile = await service.create_profile(setup.definition)
        scan = await service.create_scan(setup.target_id, profile_id=profile.id)
        work = asyncio.create_task(service.execute(setup.target_id, scan.id, options=OPTIONS))
        async with asyncio.timeout(5):
            while not module.active:
                await asyncio.sleep(0.01)
            work.cancel()
            with pytest.raises(asyncio.CancelledError):
                await work
        assert module.active == 0
        assert (await service.scan(setup.target_id, scan.id)).status == ScanStatus.CANCELLED

    asyncio.run(exercise())


def test_cancel_unleased_scan_is_terminal(setup: AssessmentSetup) -> None:
    async def exercise() -> None:
        scan = await setup.service.create_scan(setup.target_id, builtin="safe")
        service = AssessmentExecutor.from_workspace("assessment")
        await service.cancel(setup.target_id, scan.id)
        assert (await service.scan(setup.target_id, scan.id)).status == ScanStatus.CANCELLED

    asyncio.run(exercise())


def test_cli_empty_scan_and_status(setup: AssessmentSetup) -> None:
    from test_cli import run_cli

    result = run_cli(
        "--project",
        "assessment",
        "scan",
        "start",
        "--target",
        str(setup.target_id),
        "--builtin",
        "safe",
        "--confirm-authorized",
    )
    assert result.returncode == 0, result.stderr
    assert "completed" in result.stdout
    scans = asyncio.run(setup.service.scans(setup.target_id))
    assert len(scans) == 1 and scans[0].status == ScanStatus.COMPLETED
    result = run_cli(
        "--project", "assessment", "scan", "status", str(setup.target_id), str(scans[0].id)
    )
    assert result.returncode == 0 and "completed" in result.stdout
    result = run_cli(
        "--project",
        "assessment",
        "scan",
        "resume",
        str(setup.target_id),
        str(scans[0].id),
        "--confirm-authorized",
    )
    assert result.returncode == 2
    result = run_cli(
        "--project",
        "assessment",
        "scan",
        "start",
        "--target",
        str(setup.target_id),
        "--builtin",
        "safe",
    )
    assert result.returncode == 2
    result = run_cli(
        "--project",
        "assessment",
        "scan",
        "start",
        "--target",
        str(setup.target_id),
        "--confirm-authorized",
    )
    assert result.returncode == 2
    pending = asyncio.run(setup.service.create_scan(setup.target_id, builtin="safe"))
    result = run_cli(
        "--project", "assessment", "scan", "cancel", str(setup.target_id), str(pending.id)
    )
    assert result.returncode == 0
    pending = asyncio.run(setup.service.create_scan(setup.target_id, builtin="safe"))
    result = run_cli(
        "--project", "assessment", "scan", "revoke", str(setup.target_id), str(pending.id)
    )
    assert result.returncode == 0
    result = run_cli(
        "--project", "assessment", "scan", "resume", str(setup.target_id), str(pending.id)
    )
    assert result.returncode == 2


def test_authenticated_http_keeps_credentials_inside_transport(
    setup: AssessmentSetup, postgres_url: URL, monkeypatch: pytest.MonkeyPatch
) -> None:
    from apimap.application.authentication import Authentication
    from apimap.application.inventory import Inventory
    from apimap.domain.authentication import AuthMethod, Credentials
    from apimap.domain.catalog import Target
    from apimap.domain.endpoints import ReviewStatus
    from apimap.domain.urls import NormalizedURL
    from apimap.infrastructure.credential_crypto import create_key
    from apimap.infrastructure.http_transport import HTTPTransport, _Hop

    seen: list[tuple[tuple[str, str], ...]] = []

    async def exchange(
        transport: HTTPTransport,
        url: NormalizedURL,
        target: Target,
        headers: tuple[tuple[str, str], ...],
    ) -> _Hop:
        seen.append(headers)
        return _Hop(status=200)

    monkeypatch.setattr(HTTPTransport, "_exchange", exchange)

    @dataclass
    class AuthModule(Module):
        async def execute(self, context: ExecutionContext) -> None:
            assert len(context.authentication_ids) == 1
            result = await context.http.get(
                context.approved_endpoints[0].id,
                authentication_id=context.authentication_ids[0],
            )
            assert result.status == 200 and "fixture-token" not in repr(context)

    async def exercise() -> None:
        paths = resolve_workspace()
        paths.config.mkdir(parents=True, mode=0o700)
        create_key(paths)
        target = await setup.catalog.create_target("local", "http://127.0.0.1:9/", None, False)
        with _connect(postgres_url) as db:
            db.execute("UPDATE targets SET allow_loopback=true WHERE id=%s", (target.id,))
        inventory = Inventory.from_workspace("assessment")
        endpoint = (await inventory.add("local", "GET", "/ready")).endpoint
        await inventory.review(endpoint.id, ReviewStatus.APPROVED)
        authentication = await Authentication.from_workspace("assessment").add(
            "local", "reader", Credentials(AuthMethod.BEARER, (("token", "fixture-token"),))
        )
        declaration = setup.service._registry.get("example-module").model_copy(
            update={
                "capabilities": (
                    Capability.SAFE_HTTP,
                    Capability.APPROVED_ENDPOINTS,
                    Capability.SELECTED_AUTHENTICATION,
                ),
                "task_kinds": (TaskKind.ENDPOINT,),
            }
        )
        module = AuthModule(declaration)
        service = executor(setup, postgres_url, module)
        profile = await service.create_profile(setup.definition)
        scan = await service.create_scan(
            target.id,
            profile_id=profile.id,
            endpoint_ids=(endpoint.id,),
            authentication_ids=(authentication.id,),
        )
        await service.execute(target.id, scan.id, options=OPTIONS)
        assert seen == [(("Authorization", "Bearer fixture-token"),)]
        assert "fixture-token" not in repr(await service.tasks(target.id, scan.id))

    asyncio.run(exercise())


def test_heartbeat_failure_stops_module_and_keeps_scan_recoverable(
    setup: AssessmentSetup, postgres_url: URL, monkeypatch: pytest.MonkeyPatch
) -> None:
    from apimap.domain.catalog import TargetContext
    from apimap.infrastructure.database.execution_repository import ExecutionRepository
    from apimap.shared.exceptions import DatabaseError

    async def fail_heartbeat(
        repository: ExecutionRepository, owner: TargetContext, scan_id: UUID, seconds: float
    ) -> None:
        raise DatabaseError("The database is unavailable.")

    monkeypatch.setattr(ExecutionRepository, "heartbeat", fail_heartbeat)

    async def exercise() -> None:
        module = Module(setup.service._registry.get("example-module"), block=True)
        service = executor(setup, postgres_url, module)
        profile = await service.create_profile(setup.definition)
        scan = await service.create_scan(setup.target_id, profile_id=profile.id)
        with pytest.raises(DatabaseError):
            await service.execute(setup.target_id, scan.id, options=OPTIONS)
        assert module.active == 0
        assert (await service.scan(setup.target_id, scan.id)).status == ScanStatus.RUNNING

    asyncio.run(exercise())


def test_cancellation_rolls_back_inflight_result_persistence(
    setup: AssessmentSetup, postgres_url: URL, monkeypatch: pytest.MonkeyPatch
) -> None:
    from apimap.domain.assessment.scans import CheckExecution
    from apimap.domain.catalog import TargetContext
    from apimap.infrastructure.database.execution_repository import ExecutionRepository

    async def exercise() -> None:
        entered = asyncio.Event()
        original = ExecutionRepository.create_check

        async def blocked_check(
            repository: ExecutionRepository,
            owner: TargetContext,
            scan_id: UUID,
            task_id: UUID,
            observation: CheckObservation,
        ) -> CheckExecution:
            result = await original(repository, owner, scan_id, task_id, observation)
            entered.set()
            await asyncio.Event().wait()
            return result

        monkeypatch.setattr(ExecutionRepository, "create_check", blocked_check)
        module = Module(setup.service._registry.get("example-module"))
        service = executor(setup, postgres_url, module)
        profile = await service.create_profile(setup.definition)
        scan = await service.create_scan(setup.target_id, profile_id=profile.id)
        work = asyncio.create_task(service.execute(setup.target_id, scan.id, options=OPTIONS))
        # A cancellation request serializes behind an in-flight result transaction.
        # Cancel the owning coroutine to roll back that transaction first.
        async with asyncio.timeout(5):
            await entered.wait()
            work.cancel()
            with pytest.raises(asyncio.CancelledError):
                await work
        task = (await service.tasks(setup.target_id, scan.id))[0]
        assert await service.checks(setup.target_id, scan.id, task.id) == []
        assert task.status == TaskStatus.SKIPPED

    asyncio.run(exercise())


@pytest.mark.parametrize(
    ("cause", "stage"),
    [
        ("cancellation", "task"),
        ("cancellation", "scheduler"),
        ("revocation", "task"),
        ("lease", "task"),
        ("database", "task"),
        ("database", "completion"),
    ],
)
def test_worker_observes_heartbeat_stop_before_supervisor(
    setup: AssessmentSetup,
    postgres_url: URL,
    monkeypatch: pytest.MonkeyPatch,
    cause: str,
    stage: str,
) -> None:
    from apimap.application.assessment_execution import _ExecutionStop
    from apimap.domain.assessment.execution import ExecutionCancelled
    from apimap.domain.assessment.scans import CheckExecution, ErrorCode, Scan, ScanTask
    from apimap.domain.catalog import Target, TargetContext
    from apimap.domain.urls import NormalizedURL
    from apimap.infrastructure.database.execution_repository import ExecutionRepository
    from apimap.infrastructure.http_transport import HTTPTransport, _Hop
    from apimap.shared.exceptions import DatabaseError

    async def exercise() -> None:
        ready = asyncio.Event()
        allow_heartbeat = asyncio.Event()
        release_work = asyncio.Event()
        hold_heartbeat = asyncio.Event()
        heartbeat_observed = asyncio.Event()
        module_stopped = asyncio.Event()
        initial_check_written = asyncio.Event()
        completion_staged = asyncio.Event()
        after_stop_attempted = asyncio.Event()
        failures: list[Exception] = []
        requests: list[str] = []
        database_failure = DatabaseError("Heartbeat database failure.")
        original_heartbeat = ExecutionRepository.heartbeat
        original_create_check = ExecutionRepository.create_check
        original_transition_task = ExecutionRepository.transition_task
        original_wait = asyncio.wait

        async def ordered_wait[Result](
            futures: Iterable[asyncio.Future[Result]],
            *,
            timeout: float | None = None,
            return_when: str = asyncio.ALL_COMPLETED,
        ) -> tuple[set[asyncio.Future[Result]], set[asyncio.Future[Result]]]:
            pending = tuple(futures)
            result = await original_wait(pending, timeout=timeout, return_when=return_when)
            polling_module = any(
                isinstance(future, asyncio.Task)
                and future.get_name() == "controlled-assessment-module"
                for future in pending
            )
            if (
                stage == "task"
                and polling_module
                and (cause != "revocation" or initial_check_written.is_set())
            ):
                # Let the module attempt its post-stop write before the worker
                # observes the heartbeat failure and cancels it. Revocation's
                # initial check must commit before this gate is enabled.
                await after_stop_attempted.wait()
            return result

        async def gated_heartbeat(
            repository: ExecutionRepository, owner: TargetContext, scan_id: UUID, seconds: float
        ) -> None:
            await allow_heartbeat.wait()
            if cause == "database":
                raise database_failure
            await original_heartbeat(repository, owner, scan_id, seconds)

        async def observe_check(
            repository: ExecutionRepository,
            owner: TargetContext,
            scan_id: UUID,
            task_id: UUID,
            observation: CheckObservation,
        ) -> CheckExecution:
            check = await original_create_check(repository, owner, scan_id, task_id, observation)
            initial_check_written.set()
            return check

        async def stage_completion(
            repository: ExecutionRepository,
            owner: TargetContext,
            scan_id: UUID,
            task_id: UUID,
            status: TaskStatus,
            error: ErrorCode | None,
        ) -> ScanTask:
            task = await original_transition_task(
                repository, owner, scan_id, task_id, status, error
            )
            if stage == "completion" and status == TaskStatus.COMPLETED:
                completion_staged.set()
                await release_work.wait()
            return task

        async def exchange(
            transport: HTTPTransport,
            url: NormalizedURL,
            target: Target,
            headers: tuple[tuple[str, str], ...],
        ) -> _Hop:
            requests.append(url.path)
            return _Hop(status=200)

        monkeypatch.setattr(ExecutionRepository, "heartbeat", gated_heartbeat)
        monkeypatch.setattr(ExecutionRepository, "create_check", observe_check)
        monkeypatch.setattr(ExecutionRepository, "transition_task", stage_completion)
        monkeypatch.setattr(HTTPTransport, "_exchange", exchange)
        monkeypatch.setattr(asyncio, "wait", ordered_wait)

        @dataclass
        class ControlledModule(Module):
            async def execute(self, context: ExecutionContext) -> None:
                current_task = asyncio.current_task()
                assert current_task is not None
                current_task.set_name("controlled-assessment-module")
                self.active += 1
                try:
                    if cause == "revocation":
                        await context.http.get(setup.endpoint_id)
                        now = datetime.now(UTC)
                        context.results.add(
                            CheckObservation(
                                check_key="example-check",
                                status=Outcome.PASSED,
                                result=CheckResult(reason=ResultReason.EXPECTATION_MET),
                                started_at=now,
                                completed_at=now,
                            )
                        )
                    ready.set()
                    if stage == "completion":
                        return
                    await release_work.wait()
                    assert context.cancellation.is_set()
                    now = datetime.now(UTC)
                    context.results.add(
                        CheckObservation(
                            check_key="secondary-check",
                            status=Outcome.PASSED,
                            result=CheckResult(reason=ResultReason.EXPECTATION_MET),
                            started_at=now,
                            completed_at=now,
                        )
                    )
                    if cause == "revocation":
                        with pytest.raises(ExecutionDenied):
                            await context.http.get(setup.endpoint_id)
                    after_stop_attempted.set()
                finally:
                    self.active -= 1
                    module_stopped.set()

        class RacingExecutor(AssessmentExecutor):
            async def _heartbeat(
                self,
                scan: Scan,
                token: UUID,
                cancel: _ExecutionStop,
                options: ExecutionOptions,
            ) -> None:
                try:
                    await super()._heartbeat(scan, token, cancel, options)
                except Exception:
                    # Keep this task pending so execute must receive the worker's
                    # exception before it can process the heartbeat's exception.
                    heartbeat_observed.set()
                    release_work.set()
                    await hold_heartbeat.wait()
                    raise

            async def _schedule(
                self,
                scan: Scan,
                token: UUID,
                cancel: _ExecutionStop,
                options: ExecutionOptions,
            ) -> None:
                if stage == "scheduler":
                    ready.set()
                    if stage == "completion":
                        return
                    await release_work.wait()
                try:
                    await super()._schedule(scan, token, cancel, options)
                except Exception as error:
                    failures.append(error)
                    raise

        declaration = setup.service._registry.get("example-module").model_copy(
            update={
                "capabilities": (Capability.SAFE_HTTP, Capability.APPROVED_ENDPOINTS),
                "task_kinds": (TaskKind.TARGET,),
            }
        )
        module = ControlledModule(declaration)
        service = RacingExecutor(
            resolve_workspace(),
            DatabaseOptions(postgres_url, 5, 2, 0),
            "assessment",
            registry=ModuleRegistry((module,)),
        )
        profile = await service.create_profile(setup.definition)
        scan = await service.create_scan(
            setup.target_id,
            profile_id=profile.id,
            endpoint_ids=(setup.endpoint_id,),
        )
        # Ensure there is persisted unfinished work even when stopping in preparation.
        task = await service.create_task(setup.target_id, scan.id, "example-module")
        work = asyncio.create_task(service.execute(setup.target_id, scan.id, options=OPTIONS))
        replacement_owner = uuid4()
        try:
            async with asyncio.timeout(10):
                await ready.wait()
                if stage == "completion":
                    await completion_staged.wait()
                if cause == "revocation":
                    await initial_check_written.wait()
                    await service.cancel(setup.target_id, scan.id, revoke=True)
                elif cause == "cancellation":
                    await service.cancel(setup.target_id, scan.id)
                elif cause == "lease":
                    with _connect(postgres_url) as db:
                        db.execute(
                            "UPDATE scan_executions SET owner_token=%s WHERE scan_id=%s",
                            (replacement_owner, scan.id),
                        )
                allow_heartbeat.set()
                await heartbeat_observed.wait()
                if cause == "cancellation":
                    result = await work
                    assert result.status == ScanStatus.CANCELLED
                    assert isinstance(failures[0], ExecutionCancelled)
                elif cause == "revocation":
                    with pytest.raises(ExecutionDenied):
                        await work
                    assert isinstance(failures[0], ExecutionDenied)
                elif cause == "lease":
                    with pytest.raises(LeaseLost):
                        await work
                    assert isinstance(failures[0], LeaseLost)
                else:
                    with pytest.raises(DatabaseError) as raised:
                        await work
                    assert raised.value is database_failure and failures == [database_failure]
        finally:
            work.cancel()
            await asyncio.gather(work, return_exceptions=True)

        current = await service.scan(setup.target_id, scan.id)
        tasks = await service.tasks(setup.target_id, scan.id)
        if cause in ("cancellation", "revocation"):
            expected = ScanStatus.CANCELLED if cause == "cancellation" else ScanStatus.FAILED
            assert current.status == expected
            assert all(task.status == TaskStatus.SKIPPED for task in tasks)
            if cause == "revocation":
                assert current.error_code is not None and current.error_code.value == "policy"
        else:
            assert current.status == ScanStatus.RUNNING
            assert (
                await service.task(setup.target_id, scan.id, task.id)
            ).status == TaskStatus.RUNNING
        assert module.active == 0
        if stage == "task":
            assert module_stopped.is_set() and after_stop_attempted.is_set()
        checks = await service.checks(setup.target_id, scan.id, task.id)
        assert [check.observation.check_key for check in checks] == (
            ["example-check"] if cause == "revocation" else []
        )
        assert requests == (["/ready"] if cause == "revocation" else [])
        with _connect(postgres_url) as db:
            row = db.execute(
                "SELECT owner_token, requests_used FROM scan_executions WHERE scan_id=%s",
                (scan.id,),
            ).fetchone()
            assert row == (
                replacement_owner if cause == "lease" else None,
                1 if cause == "revocation" else 0,
            )

    asyncio.run(exercise())
