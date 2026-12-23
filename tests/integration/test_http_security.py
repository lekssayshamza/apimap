"""Real built-in module execution against PostgreSQL and controlled HTTP servers."""

import asyncio
import json
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from uuid import UUID, uuid4

import pytest
from aiohttp import web
from sqlalchemy.engine import URL
from test_assessment import AssessmentSetup
from test_assessment import setup as setup
from test_postgres import _connect
from test_postgres import postgres_url as postgres_url

from apimap.application.assessment_execution import AssessmentExecutor
from apimap.application.inventory import Inventory
from apimap.domain.assessment.execution import ExecutionOptions
from apimap.domain.assessment.header_details import HeaderDetail
from apimap.domain.assessment.modules import Mode, Risk, Setting
from apimap.domain.assessment.profiles import (
    ExecutionLimits,
    ModuleSelection,
    ProfileDefinition,
    ProfileSettings,
)
from apimap.domain.assessment.scans import Outcome, ScanStatus
from apimap.domain.endpoints import ReviewStatus
from apimap.infrastructure.database.execution_repository import execution_transaction
from apimap.shared.exceptions import InputError

pytestmark = pytest.mark.postgres
MODULE_ID = "http-methods-security-headers"
OPTIONS = ExecutionOptions(lease_seconds=6, heartbeat_seconds=0.1)


@asynccontextmanager
async def server(
    handler: Callable[[web.Request], Awaitable[web.StreamResponse]],
) -> AsyncIterator[str]:
    app = web.Application()
    app.router.add_route("*", "/{route:.*}", handler)
    runner = web.AppRunner(app, shutdown_timeout=0.1)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    try:
        port = runner.addresses[0][1]
        yield f"http://127.0.0.1:{port}/"
    finally:
        await runner.cleanup()


async def prepare(
    setup: AssessmentSetup,
    url: URL,
    root: str,
    *,
    budget: int = 25,
    task_budget: int = 25,
    explicit: bool = False,
) -> tuple[AssessmentExecutor, UUID, UUID, tuple[UUID, ...]]:
    target = await setup.catalog.create_target("headers", root, None, False)
    with _connect(url) as db:
        db.execute("UPDATE targets SET allow_loopback=true WHERE id=%s", (target.id,))
    inventory = Inventory.from_workspace("assessment")
    endpoint_ids = []
    for method, path in (("GET", "/a"), ("GET", "/b"), ("POST", "/post")):
        endpoint = (await inventory.add("headers", method, path)).endpoint
        await inventory.review(endpoint.id, ReviewStatus.APPROVED)
        endpoint_ids.append(endpoint.id)
    service = AssessmentExecutor.from_workspace("assessment")
    configuration = (Setting(key="endpoints", value=(endpoint_ids[0],)),) if explicit else ()
    profile = await service.create_profile(
        ProfileDefinition(
            name="Headers",
            settings=ProfileSettings(
                modules=(ModuleSelection(module_id=MODULE_ID, configuration=configuration),),
                mode=Mode.PASSIVE,
                max_risk=Risk.LOW,
                limits=ExecutionLimits(
                    request_budget=budget, task_request_budget=task_budget, max_concurrency=1
                ),
            ),
        )
    )
    return service, target.id, profile.id, tuple(endpoint_ids)


@pytest.mark.parametrize("unsupported", [False, True])
def test_real_module_methods_headers_redirects_and_selection(
    setup: AssessmentSetup,
    postgres_url: URL,
    unsupported: bool,
) -> None:
    async def exercise() -> None:
        requests: list[tuple[str, str]] = []

        async def handler(request: web.Request) -> web.Response:
            requests.append((request.method, request.path))
            assert request.headers.get("Authorization") is None
            assert request.headers.get("Cookie") is None
            if request.query.get("hop") != "1":
                return web.Response(status=303, headers={"Location": request.path + "?hop=1"})
            return web.Response(
                text="private-body-marker",
                content_type="text/html",
                headers={
                    "Allow": "GET, HEAD, OPTIONS, TRACE, DELETE"
                    + (", PROPFIND" if unsupported else ""),
                    "X-Content-Type-Options": "nosniff",
                    "Content-Security-Policy": "default-src *; report-uri https://secret@example.test/",
                    "Referrer-Policy": "unsafe-url",
                    "Permissions-Policy": "camera=()",
                    "Set-Cookie": "private-cookie-marker",
                    "X-Secret": "private-header-marker",
                },
            )

        async with server(handler) as root:
            service, target, profile, endpoints = await prepare(
                setup, postgres_url, root, explicit=True
            )
            # A selected auth reference grants no implicit credential attachment.
            auth_id = uuid4()
            with _connect(postgres_url) as db:
                db.execute(
                    "INSERT INTO auth_profiles(id,project_id,target_id,name,method) "
                    "VALUES (%s,%s,%s,'unused','bearer')",
                    (auth_id, setup.project_id, target),
                )
            scan = await service.create_scan(
                target, profile_id=profile, endpoint_ids=endpoints, authentication_ids=(auth_id,)
            )
            result = await service.execute(target, scan.id, options=OPTIONS)
            assert result.status == ScanStatus.COMPLETED
            assert requests == [("OPTIONS", "/a"), ("OPTIONS", "/a"), ("GET", "/a"), ("GET", "/a")]
            tasks = await service.tasks(target, scan.id)
            assert len(tasks) == 1 and tasks[0].endpoint_id == endpoints[0]
            checks = await service.checks(target, scan.id, tasks[0].id)
            assert len(checks) == 6
            methods = next(
                check for check in checks if check.observation.check_key == "http-methods"
            )
            assert methods.observation.status == Outcome.INCONCLUSIVE
            assert methods.observation.result.detail == (
                HeaderDetail.ALLOW_UNSUPPORTED if unsupported else HeaderDetail.RISKY_ADVERTISED
            )
            assert methods.observation.result.severity is None
            csp = next(
                check
                for check in checks
                if check.observation.check_key == "content-security-policy"
            )
            assert csp.observation.status == Outcome.FINDING and csp.observation.result.remediation
            with _connect(postgres_url) as db:
                assert db.execute(
                    "SELECT requests_used FROM scan_executions WHERE scan_id=%s", (scan.id,)
                ).fetchone() == (4,)
                stored = json.dumps(
                    db.execute(
                        "SELECT result FROM check_executions WHERE scan_id=%s", (scan.id,)
                    ).fetchall()
                )
            for secret in (
                "private-body-marker",
                "private-cookie-marker",
                "private-header-marker",
                "secret@example",
            ):
                assert secret not in stored
            # Replaying an observation still requires execution ownership.
            async with execution_transaction(service._options, uuid4()) as repository:
                await repository.acquire(result.owner, scan.id, 30)
                assert (
                    await repository.create_check(
                        result.owner, scan.id, tasks[0].id, methods.observation
                    )
                    == methods
                )
                await repository.release(result.owner, scan.id)

    asyncio.run(exercise())


@pytest.mark.parametrize(("budget", "task_budget"), [(1, 25), (25, 1)])
def test_both_methods_share_durable_allowances(
    setup: AssessmentSetup,
    postgres_url: URL,
    budget: int,
    task_budget: int,
) -> None:
    async def exercise() -> None:
        methods = []

        async def handler(request: web.Request) -> web.Response:
            methods.append(request.method)
            return web.Response(status=405 if request.method == "OPTIONS" else 200)

        async with server(handler) as root:
            service, target, profile, endpoints = await prepare(
                setup,
                postgres_url,
                root,
                budget=budget,
                task_budget=task_budget,
                explicit=True,
            )
            scan = await service.create_scan(target, profile_id=profile, endpoint_ids=endpoints)
            await service.execute(target, scan.id, options=OPTIONS)
            assert methods == ["OPTIONS"]
            task = (await service.tasks(target, scan.id))[0]
            checks = await service.checks(target, scan.id, task.id)
            assert len(checks) == 6
            assert all(
                check.observation.status == Outcome.SKIPPED
                for check in checks
                if check.observation.check_key != "http-methods"
            )

    asyncio.run(exercise())


def test_default_selection_and_invalid_configured_membership(
    setup: AssessmentSetup,
    postgres_url: URL,
) -> None:
    async def exercise() -> None:
        hits = []

        async def handler(request: web.Request) -> web.Response:
            hits.append((request.method, request.path))
            return web.Response(headers={"Allow": "GET, OPTIONS"}, content_type="application/json")

        async with server(handler) as root:
            service, target, profile, endpoints = await prepare(setup, postgres_url, root)
            scan = await service.create_scan(target, profile_id=profile, endpoint_ids=endpoints)
            await service.execute(target, scan.id, options=OPTIONS)
            assert set(hits) == {("OPTIONS", "/a"), ("GET", "/a"), ("OPTIONS", "/b"), ("GET", "/b")}
            assert len(await service.tasks(target, scan.id)) == 2
            definition = await service.profile(profile)
            for selection in ((setup.other_endpoint_id,), (uuid4(),), (endpoints[2],)):
                replacement = definition.settings.model_copy(
                    update={
                        "modules": (
                            ModuleSelection(
                                module_id=MODULE_ID,
                                configuration=(Setting(key="endpoints", value=selection),),
                            ),
                        ),
                    }
                )
                await service.update_profile(
                    profile, ProfileDefinition(name="Headers", settings=replacement)
                )
                with pytest.raises(InputError, match="approved GET endpoints"):
                    await service.create_scan(target, profile_id=profile, endpoint_ids=endpoints)
            assert len(hits) == 4

    asyncio.run(exercise())


def test_cancellation_stops_inflight_options(setup: AssessmentSetup, postgres_url: URL) -> None:
    async def exercise() -> None:
        entered, blocked = asyncio.Event(), asyncio.Event()
        methods = []

        async def handler(request: web.Request) -> web.Response:
            methods.append(request.method)
            entered.set()
            await blocked.wait()
            return web.Response()

        async with server(handler) as root:
            service, target, profile, endpoints = await prepare(
                setup, postgres_url, root, explicit=True
            )
            scan = await service.create_scan(target, profile_id=profile, endpoint_ids=endpoints)
            work = asyncio.create_task(service.execute(target, scan.id, options=OPTIONS))
            try:
                async with asyncio.timeout(10):
                    await entered.wait()
                    await service.cancel(target, scan.id)
                    result = await work
                assert result.status == ScanStatus.CANCELLED
                assert methods == ["OPTIONS"]
                task = (await service.tasks(target, scan.id))[0]
                assert await service.checks(target, scan.id, task.id) == []
            finally:
                blocked.set()
                work.cancel()
                await asyncio.gather(work, return_exceptions=True)

    asyncio.run(exercise())


def test_transport_failures_remain_errors_and_unapproved_endpoints_cannot_run(
    setup: AssessmentSetup,
    postgres_url: URL,
) -> None:
    async def exercise() -> None:
        methods = []

        async def handler(request: web.Request) -> web.Response:
            methods.append(request.method)
            return web.Response(status=302, headers={"Location": "http://outside.example.test/"})

        async with server(handler) as root:
            service, target, profile, endpoints = await prepare(
                setup, postgres_url, root, explicit=True
            )
            scan = await service.create_scan(target, profile_id=profile, endpoint_ids=endpoints)
            await service.execute(target, scan.id, options=OPTIONS)
            task = (await service.tasks(target, scan.id))[0]
            assert all(
                check.observation.status == Outcome.ERROR
                for check in await service.checks(target, scan.id, task.id)
            )
            assert methods == ["OPTIONS", "GET"]
            pending = await service.create_scan(target, profile_id=profile, endpoint_ids=endpoints)
            await Inventory.from_workspace("assessment").review(endpoints[0], ReviewStatus.REJECTED)
            with pytest.raises(InputError):
                await service.execute(target, pending.id, options=OPTIONS)
            assert len(methods) == 2
            assert not await service.tasks(target, pending.id)

    asyncio.run(exercise())


def test_resume_retains_options_observation_and_avoids_repeating_options(
    setup: AssessmentSetup,
    postgres_url: URL,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from apimap.domain.assessment.execution import LeaseLost
    from apimap.domain.assessment.scans import CheckExecution, CheckObservation
    from apimap.domain.catalog import TargetContext
    from apimap.infrastructure.database.execution_repository import ExecutionRepository

    async def exercise() -> None:
        initial_check = asyncio.Event()
        get_started, release_get = asyncio.Event(), asyncio.Event()
        methods: list[str] = []
        original_create = ExecutionRepository.create_check

        async def create_check(
            repository: ExecutionRepository,
            owner: TargetContext,
            scan_id: UUID,
            task_id: UUID,
            observation: CheckObservation,
        ) -> CheckExecution:
            check = await original_create(repository, owner, scan_id, task_id, observation)
            initial_check.set()
            return check

        monkeypatch.setattr(ExecutionRepository, "create_check", create_check)

        async def handler(request: web.Request) -> web.Response:
            methods.append(request.method)
            if request.method == "GET" and methods.count("GET") == 1:
                get_started.set()
                await release_get.wait()
            return web.Response(headers={"Allow": "GET, OPTIONS"}, content_type="application/json")

        async with server(handler) as root:
            service, target, profile, endpoints = await prepare(
                setup, postgres_url, root, explicit=True
            )
            scan = await service.create_scan(target, profile_id=profile, endpoint_ids=endpoints)
            work = asyncio.create_task(service.execute(target, scan.id, options=OPTIONS))
            try:
                async with asyncio.timeout(15):
                    await get_started.wait()
                    await initial_check.wait()
                    with _connect(postgres_url) as db:
                        row = db.execute(
                            "SELECT owner_token FROM scan_executions WHERE scan_id=%s", (scan.id,)
                        ).fetchone()
                    assert row is not None and isinstance(row[0], UUID)
                    # The parent lock waits for the incremental result transaction to commit.
                    async with execution_transaction(service._options, row[0]) as repository:
                        current = await repository.scan(scan.owner, scan.id, lock=True)
                        task = (await repository.tasks(current))[0]
                        before = await repository.check(task, "http-methods")

                    def replace_owner() -> None:
                        with _connect(postgres_url) as db:
                            db.execute(
                                "UPDATE scan_executions SET owner_token=%s WHERE scan_id=%s",
                                (uuid4(), scan.id),
                            )

                    await asyncio.to_thread(replace_owner)
                    with pytest.raises(LeaseLost):
                        await work
                    with _connect(postgres_url) as db:
                        db.execute(
                            "UPDATE scan_executions SET acquired_at=now()-interval '3 minutes', "
                            "heartbeat_at=now()-interval '2 minutes', "
                            "expires_at=now()-interval '1 minute' "
                            "WHERE scan_id=%s",
                            (scan.id,),
                        )
                    release_get.set()
                    result = await service.execute(target, scan.id, resume=True, options=OPTIONS)
                assert result.status == ScanStatus.COMPLETED
                assert methods == ["OPTIONS", "GET", "GET"]
                assert await service.check(target, scan.id, task.id, "http-methods") == before
                assert len(await service.checks(target, scan.id, task.id)) == 6
                assert (await service.task(target, scan.id, task.id)).attempt_count == 2
            finally:
                release_get.set()
                work.cancel()
                await asyncio.gather(work, return_exceptions=True)

    asyncio.run(exercise())


def test_result_constraint_and_migration_preserve_bounded_evidence(
    setup: AssessmentSetup,
    postgres_url: URL,
) -> None:
    from alembic import command
    from psycopg.errors import CheckViolation
    from sqlalchemy import Connection
    from test_postgres import _revision

    from apimap.infrastructure.database.migration import migration_config, upgrade_database
    from apimap.infrastructure.database.session import open_database
    from apimap.shared.exceptions import DatabaseError

    async def exercise() -> None:
        async def handler(request: web.Request) -> web.Response:
            return web.Response(headers={"Allow": "GET, TRACE"}, content_type="text/html")

        async with server(handler) as root:
            service, target, profile, endpoints = await prepare(
                setup, postgres_url, root, explicit=True
            )
            scan = await service.create_scan(target, profile_id=profile, endpoint_ids=endpoints)
            await service.execute(target, scan.id, options=OPTIONS)
            task = (await service.tasks(target, scan.id))[0]
            checks = await service.checks(target, scan.id, task.id)
            result = checks[0].observation.result.model_dump(mode="json")
            with _connect(postgres_url) as db:
                for invalid in (
                    dict(result, detail="untrusted-secret"),
                    dict(result, remediation="untrusted-secret"),
                    dict(result, advertised_methods=["X-UNTRUSTED"]),
                    dict(result, advertised_methods="GET"),
                    dict(result, body="untrusted-body"),
                ):
                    with pytest.raises(CheckViolation):
                        db.execute(
                            "UPDATE check_executions SET result=%s::jsonb WHERE id=%s",
                            (json.dumps(invalid), checks[0].id),
                        )

            async def downgrade() -> None:
                with migration_config() as config:

                    def apply(connection: Connection) -> None:
                        config.attributes["connection"] = connection
                        command.downgrade(config, "0008_execution")

                    async with (
                        open_database(service._options) as database,
                        database.connection() as connection,
                        connection.begin(),
                    ):
                        await connection.run_sync(apply)

            with pytest.raises(DatabaseError):
                await downgrade()
            assert _revision(postgres_url) == "0012_authentication_redirects"
            assert await service.checks(target, scan.id, task.id) == checks
            with _connect(postgres_url) as db:
                db.execute("DELETE FROM check_executions WHERE scan_id=%s", (scan.id,))
            await downgrade()
            assert _revision(postgres_url) == "0008_execution"
            await upgrade_database(service._options)
            assert _revision(postgres_url) == "0012_authentication_redirects"

    asyncio.run(exercise())


def test_unknown_method_diagnostic_migration_is_additive_and_reversible(
    setup: AssessmentSetup,
    postgres_url: URL,
) -> None:
    from datetime import UTC, datetime

    from alembic import command
    from psycopg.errors import CheckViolation
    from sqlalchemy import Connection
    from test_postgres import _revision

    from apimap.domain.assessment.header_rules import assess_methods
    from apimap.domain.assessment.modules import ResponseMetadata
    from apimap.domain.assessment.scans import (
        CheckObservation,
        CheckResult,
        ResultReason,
        TaskStatus,
    )
    from apimap.domain.endpoints import Method
    from apimap.infrastructure.database.migration import migration_config, upgrade_database
    from apimap.infrastructure.database.session import open_database
    from apimap.shared.exceptions import DatabaseError

    async def exercise() -> None:
        service = setup.service

        async def downgrade() -> None:
            with migration_config() as config:

                def apply(connection: Connection) -> None:
                    config.attributes["connection"] = connection
                    command.downgrade(config, "0009_http_headers")

                async with (
                    open_database(service._options) as database,
                    database.connection() as connection,
                    connection.begin(),
                ):
                    await connection.run_sync(apply)

        await downgrade()
        assert _revision(postgres_url) == "0009_http_headers"
        profile = await service.create_profile(setup.definition)
        scan = await service.create_scan(setup.target_id, profile_id=profile.id)
        await service.transition_scan(setup.target_id, scan.id, ScanStatus.QUEUED)
        await service.transition_scan(setup.target_id, scan.id, ScanStatus.RUNNING)
        task = await service.create_task(setup.target_id, scan.id, "example-module")
        await service.transition_task(setup.target_id, scan.id, task.id, TaskStatus.RUNNING)
        now = datetime.now(UTC)
        previous = await service.create_check(
            setup.target_id,
            scan.id,
            task.id,
            CheckObservation(
                check_key="example-check",
                status=Outcome.PASSED,
                result=CheckResult(
                    reason=ResultReason.EXPECTATION_MET,
                    detail=HeaderDetail.METHODS_ADVERTISED,
                    advertised_methods=(Method.GET,),
                    http_status=200,
                ),
                started_at=now,
                completed_at=now,
            ),
        )
        outcome, result = assess_methods(ResponseMetadata(200, (("Allow", "GET, PROPFIND"),)))
        observation = CheckObservation(
            check_key="secondary-check",
            status=outcome,
            result=result,
            started_at=now,
            completed_at=now,
        )
        with pytest.raises(DatabaseError):
            await service.create_check(setup.target_id, scan.id, task.id, observation)

        await upgrade_database(service._options)
        assert _revision(postgres_url) == "0012_authentication_redirects"
        assert await service.check(setup.target_id, scan.id, task.id, "example-check") == previous
        current = await service.create_check(setup.target_id, scan.id, task.id, observation)
        assert current.observation.status == Outcome.INCONCLUSIVE
        assert current.observation.result.detail == HeaderDetail.ALLOW_UNSUPPORTED
        assert current.observation.result.advertised_methods == (Method.GET,)
        assert "PROPFIND" not in current.observation.model_dump_json()
        with _connect(postgres_url) as db:
            for invalid in (
                dict(result.model_dump(mode="json"), detail="PROPFIND"),
                dict(result.model_dump(mode="json"), advertised_methods=["PROPFIND"]),
                dict(result.model_dump(mode="json"), body="private-body"),
            ):
                with pytest.raises(CheckViolation):
                    db.execute(
                        "UPDATE check_executions SET result=%s::jsonb WHERE id=%s",
                        (json.dumps(invalid), current.id),
                    )
        with pytest.raises(DatabaseError):
            await downgrade()
        assert _revision(postgres_url) == "0012_authentication_redirects"
        assert await service.check(setup.target_id, scan.id, task.id, "secondary-check") == current

        with _connect(postgres_url) as db:
            db.execute("DELETE FROM check_executions WHERE id=%s", (current.id,))
        await downgrade()
        assert _revision(postgres_url) == "0009_http_headers"
        assert await service.check(setup.target_id, scan.id, task.id, "example-check") == previous
        await upgrade_database(service._options)
        assert _revision(postgres_url) == "0012_authentication_redirects"

    asyncio.run(exercise())
