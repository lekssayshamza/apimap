"""Authentication comparisons through the real executor, credentials, and PostgreSQL."""

import asyncio
import json
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime
from uuid import UUID, uuid4

import pytest
from aiohttp import web
from sqlalchemy.engine import URL
from test_assessment import AssessmentSetup
from test_assessment import setup as setup
from test_http_security import server
from test_postgres import _connect
from test_postgres import postgres_url as postgres_url
from typer.testing import CliRunner

from apimap.application.assessment_execution import _HTTP, AssessmentExecutor
from apimap.application.authentication import Authentication
from apimap.application.inventory import Inventory
from apimap.cli.app import create_app
from apimap.domain.assessment.authentication_details import AuthenticationDetail as Detail
from apimap.domain.assessment.authentication_rules import compare_access
from apimap.domain.assessment.execution import ExecutionDenied, ExecutionOptions, LeaseLost
from apimap.domain.assessment.modules import (
    Capability,
    Mode,
    ModuleRegistry,
    ResponseMetadata,
    Risk,
    Setting,
)
from apimap.domain.assessment.profiles import (
    ExecutionLimits,
    ModuleSelection,
    ProfileDefinition,
    ProfileSettings,
)
from apimap.domain.assessment.scans import (
    CheckObservation,
    Outcome,
    ResultReason,
    Scan,
    ScanSnapshot,
    ScanStatus,
    ScanTask,
    TaskStatus,
)
from apimap.domain.authentication import AuthMethod, Credentials
from apimap.domain.endpoints import ReviewStatus
from apimap.infrastructure.credential_crypto import create_key
from apimap.infrastructure.database.assessment_repository import assessment_transaction
from apimap.infrastructure.database.execution_repository import execution_transaction
from apimap.infrastructure.workspace import resolve_workspace
from apimap.shared.exceptions import InputError

pytestmark = pytest.mark.postgres
MODULE_ID = "authentication-access-comparison"
TOKEN = "comparison-private-token"
OPTIONS = ExecutionOptions(lease_seconds=6, heartbeat_seconds=0.1)


@dataclass(frozen=True)
class Prepared:
    service: AssessmentExecutor
    target: UUID
    profile: UUID
    authentication: UUID
    endpoints: tuple[UUID, ...]

    async def scan(self, *, modern: bool = False) -> Scan:
        if modern:
            plan = await self.service.resolve_plan(
                self.target,
                profile_id=self.profile,
                endpoint_ids=self.endpoints,
                authentication_ids=(self.authentication,),
            )
            return await self.service.create_scan_from_plan(
                plan,
                confirmed_digest=plan.digest(),
                acknowledge_active=True,
            )
        return await self.service.create_scan(
            self.target,
            profile_id=self.profile,
            endpoint_ids=self.endpoints,
            authentication_ids=(self.authentication,),
            acknowledge_active=True,
        )


async def prepare(
    setup: AssessmentSetup,
    url: URL,
    root: str,
    *,
    explicit: bool = True,
    budget: int = 20,
    task_budget: int = 20,
) -> Prepared:
    paths = resolve_workspace()
    paths.config.mkdir(parents=True, mode=0o700)
    create_key(paths)
    target = await setup.catalog.create_target("access", root, None, False)
    with _connect(url) as db:
        db.execute("UPDATE targets SET allow_loopback=true WHERE id=%s", (target.id,))
    inventory = Inventory.from_workspace("assessment")
    endpoints = []
    for method, path in (("GET", "/a"), ("GET", "/b"), ("POST", "/post"), ("GET", "/{id}")):
        endpoint = (await inventory.add("access", method, path)).endpoint
        await inventory.review(endpoint.id, ReviewStatus.APPROVED)
        endpoints.append(endpoint.id)
    auth = await Authentication.from_workspace("assessment").add(
        "access", "private-profile-name", Credentials(AuthMethod.BEARER, (("token", TOKEN),))
    )
    service = AssessmentExecutor.from_workspace("assessment")
    configuration = (Setting(key="endpoints", value=(endpoints[0],)),) if explicit else ()
    profile = await service.create_profile(
        ProfileDefinition(
            name="Access comparison",
            settings=ProfileSettings(
                modules=(ModuleSelection(module_id=MODULE_ID, configuration=configuration),),
                mode=Mode.ACTIVE,
                max_risk=Risk.LOW,
                limits=ExecutionLimits(
                    request_budget=budget, task_request_budget=task_budget, max_concurrency=1
                ),
            ),
        )
    )
    return Prepared(service, target.id, profile.id, auth.id, tuple(endpoints))


@pytest.mark.parametrize(
    ("anonymous_redirected", "authenticated_redirected"),
    [(False, False), (True, False), (False, True), (True, True)],
)
@pytest.mark.parametrize("denial", [401, 403])
def test_real_comparison_redirects_and_bounded_safe_evidence(
    setup: AssessmentSetup,
    postgres_url: URL,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
    anonymous_redirected: bool,
    authenticated_redirected: bool,
    denial: int,
) -> None:
    async def exercise() -> None:
        hits: list[tuple[str, str, bool]] = []
        metadata: list[ResponseMetadata] = []
        original_get = _HTTP.get

        async def get(
            http: _HTTP, endpoint_id: UUID, *, authentication_id: UUID | None = None
        ) -> ResponseMetadata:
            response = await original_get(http, endpoint_id, authentication_id=authentication_id)
            metadata.append(response)
            return response

        monkeypatch.setattr(_HTTP, "get", get)

        async def handler(request: web.Request) -> web.Response:
            authenticated = request.headers.get("Authorization") == f"Bearer {TOKEN}"
            assert request.headers.get("Cookie") is None
            hits.append((request.method, request.path, authenticated))
            redirected = authenticated_redirected if authenticated else anonymous_redirected
            if redirected and request.path != "/private-login":
                return web.Response(
                    status=302,
                    headers={
                        "Location": "/private-login?private-redirect=1",
                        "Set-Cookie": "private-cookie",
                    },
                )
            return web.Response(
                status=200 if authenticated else denial,
                text="private-response-body",
                headers={"Set-Cookie": "private-cookie", "X-Private": "private-header"},
            )

        async with server(handler) as root:
            ready = await prepare(setup, postgres_url, root)
            scan = await ready.scan()
            assert scan.configuration.authentication_ids == (ready.authentication,)
            assert scan.configuration.modules[0].max_authentication_profiles == 1
            result = await ready.service.execute(ready.target, scan.id, options=OPTIONS)
            assert result.status == ScanStatus.COMPLETED
            expected = [("GET", "/a", False)]
            if anonymous_redirected:
                expected.append(("GET", "/private-login", False))
            expected.append(("GET", "/a", True))
            if authenticated_redirected:
                expected.append(("GET", "/private-login", True))
            assert hits == expected
            assert [response.redirected for response in metadata] == [
                anonymous_redirected,
                authenticated_redirected,
            ]
            for response in metadata:
                fields = asdict(response)
                assert (
                    not {"final_url", "redirects", "location", "query", "fragment"} & fields.keys()
                )
                assert "private-login" not in json.dumps(fields)
                assert "private-redirect" not in json.dumps(fields)
            (task,) = await ready.service.tasks(ready.target, scan.id)
            (check,) = await ready.service.checks(ready.target, scan.id, task.id)
            redirected = anonymous_redirected or authenticated_redirected
            assert check.observation.status == (
                Outcome.INCONCLUSIVE if redirected else Outcome.PASSED
            )
            assert check.observation.result.detail == (
                Detail.REDIRECTED if redirected else Detail.ACCESS_OBSERVED
            )
            assert check.observation.result.http_status == denial
            assert check.observation.result.authenticated_http_status == 200
            with _connect(postgres_url) as db:
                assert db.execute(
                    "SELECT requests_used FROM scan_executions WHERE scan_id=%s", (scan.id,)
                ).fetchone() == (len(expected),)
                assert db.execute(
                    "SELECT requests_used FROM scan_tasks WHERE id=%s", (task.id,)
                ).fetchone() == (len(expected),)
                stored = json.dumps(
                    db.execute(
                        "SELECT result FROM check_executions WHERE scan_id=%s", (scan.id,)
                    ).fetchall()
                )
            for secret in (
                TOKEN,
                "private-response-body",
                "private-cookie",
                "private-header",
                "private-profile-name",
                str(ready.authentication),
                root,
                "private-login",
                "private-redirect",
            ):
                assert secret not in stored + repr(check) + caplog.text
            async with execution_transaction(ready.service._options, uuid4()) as repository:
                await repository.acquire(scan.owner, scan.id, 30)
                assert (
                    await repository.create_check(scan.owner, scan.id, task.id, check.observation)
                    == check
                )
                await repository.release(scan.owner, scan.id)

    asyncio.run(exercise())


def test_scan_creation_and_cli_reject_zero_or_multiple_authentication_profiles(
    setup: AssessmentSetup,
    postgres_url: URL,
) -> None:
    async def exercise() -> Prepared:
        ready = await prepare(setup, postgres_url, "http://127.0.0.1:9/")
        for selection in ((), (ready.authentication, uuid4())):
            with pytest.raises(InputError, match="exactly one selected authentication"):
                await ready.service.create_scan(
                    ready.target,
                    profile_id=ready.profile,
                    endpoint_ids=ready.endpoints,
                    authentication_ids=selection,
                    acknowledge_active=True,
                )
        foreign = await Authentication.from_workspace("assessment").add(
            "other", "other-reader", Credentials(AuthMethod.BEARER, (("token", TOKEN),))
        )
        for invalid_reference in ((uuid4(),), (foreign.id,)):
            with pytest.raises(InputError, match="references must belong to this target"):
                await ready.service.create_scan(
                    ready.target,
                    profile_id=ready.profile,
                    endpoint_ids=ready.endpoints,
                    authentication_ids=invalid_reference,
                    acknowledge_active=True,
                )
        with _connect(postgres_url) as db:
            assert db.execute("SELECT count(*) FROM scans").fetchone() == (0,)
        return ready

    ready = asyncio.run(exercise())
    for extra in (
        [],
        ["--authentication", str(ready.authentication), "--authentication", str(uuid4())],
    ):
        result = CliRunner().invoke(
            create_app(),
            [
                "--project",
                "assessment",
                "scan",
                "start",
                "--target",
                str(ready.target),
                "--profile",
                str(ready.profile),
                "--endpoint",
                str(ready.endpoints[0]),
                "--confirm-authorized",
                *extra,
            ],
        )
        assert result.exit_code == 2
        assert "exactly one selected authentication" in result.output
        assert TOKEN not in result.output and "private-profile-name" not in result.output


@pytest.mark.parametrize("explicit", [False, True])
def test_selection_only_assesses_approved_concrete_gets(
    setup: AssessmentSetup,
    postgres_url: URL,
    explicit: bool,
) -> None:
    async def exercise() -> None:
        hits = []

        async def handler(request: web.Request) -> web.Response:
            hits.append((request.method, request.path))
            return web.Response(status=200 if request.headers.get("Authorization") else 403)

        async with server(handler) as root:
            ready = await prepare(setup, postgres_url, root, explicit=explicit)
            scan = await ready.scan()
            await ready.service.execute(ready.target, scan.id, options=OPTIONS)
            expected = [("GET", "/a")] * 2
            assert sorted(hits) == sorted(expected if explicit else expected + [("GET", "/b")] * 2)
            tasks = await ready.service.tasks(ready.target, scan.id)
            if not explicit:
                template = next(task for task in tasks if task.endpoint_id == ready.endpoints[3])
                assert (await ready.service.checks(ready.target, scan.id, template.id))[
                    0
                ].observation.status == Outcome.SKIPPED
            pending = await ready.scan()
            await Inventory.from_workspace("assessment").review(
                ready.endpoints[0], ReviewStatus.REJECTED
            )
            before = list(hits)
            with pytest.raises(ExecutionDenied):
                await ready.service.execute(ready.target, pending.id, options=OPTIONS)
            assert hits == before and not await ready.service.tasks(ready.target, pending.id)

    asyncio.run(exercise())


def test_changed_declaration_limit_invalidates_pinned_execution(
    setup: AssessmentSetup, postgres_url: URL
) -> None:
    from apimap.assessment.authentication_access import AuthenticationAccessComparisonModule

    async def exercise() -> None:
        ready = await prepare(setup, postgres_url, "http://127.0.0.1:9/")
        scan = await ready.scan()
        module = AuthenticationAccessComparisonModule()
        module.declaration = module.declaration.model_copy(
            update={"max_authentication_profiles": 2}
        )
        ready.service._registry = ModuleRegistry((module,))
        with pytest.raises(ExecutionDenied):
            await ready.service.execute(ready.target, scan.id, options=OPTIONS)
        assert (await ready.service.scan(ready.target, scan.id)).configuration == scan.configuration
        assert not await ready.service.tasks(ready.target, scan.id)

    asyncio.run(exercise())


@pytest.mark.parametrize("initial_required", [False, True])
def test_changed_authentication_requirement_invalidates_unbounded_declaration(
    setup: AssessmentSetup,
    postgres_url: URL,
    initial_required: bool,
) -> None:
    from apimap.assessment.authentication_access import AuthenticationAccessComparisonModule

    async def exercise() -> None:
        ready = await prepare(setup, postgres_url, "http://127.0.0.1:9/")
        module = AuthenticationAccessComparisonModule()
        capabilities = (Capability.APPROVED_ENDPOINTS, Capability.SAFE_HTTP)
        module.declaration = module.declaration.model_copy(
            update={
                "max_authentication_profiles": None,
                "capabilities": capabilities
                + ((Capability.SELECTED_AUTHENTICATION,) if initial_required else ()),
            }
        )
        ready.service._registry = ModuleRegistry((module,))
        plan = await ready.service.resolve_plan(
            ready.target,
            profile_id=ready.profile,
            endpoint_ids=ready.endpoints,
            authentication_ids=(ready.authentication,),
        )
        scan = await ready.service.create_scan_from_plan(
            plan,
            confirmed_digest=plan.digest(),
            acknowledge_active=True,
        )
        assert scan.configuration.modules[0].requires_authentication is initial_required
        module.declaration = module.declaration.model_copy(
            update={
                "capabilities": capabilities
                + (() if initial_required else (Capability.SELECTED_AUTHENTICATION,)),
            }
        )
        ready.service._registry = ModuleRegistry((module,))
        with pytest.raises(ExecutionDenied):
            await ready.service.execute(ready.target, scan.id, options=OPTIONS)
        assert not await ready.service.tasks(ready.target, scan.id)
        assert (await ready.service.scan(ready.target, scan.id)).configuration == scan.configuration

    asyncio.run(exercise())


@pytest.mark.parametrize(
    ("current_required", "references"),
    [
        pytest.param(False, False, id="unchanged-without-references"),
        pytest.param(False, True, id="unchanged-with-unused-references"),
        pytest.param(True, False, id="new-prerequisite-without-references"),
        pytest.param(True, True, id="new-prerequisite-with-references"),
    ],
)
def test_legacy_snapshot_preserves_historical_authentication_prerequisite(
    setup: AssessmentSetup,
    postgres_url: URL,
    current_required: bool,
    references: bool,
) -> None:
    from apimap.assessment.http_security import HTTPSecurityModule

    async def exercise() -> None:
        hits = []

        async def handler(request: web.Request) -> web.Response:
            authenticated = request.headers.get("Authorization") is not None
            hits.append((request.method, authenticated))
            return web.Response(status=200 if authenticated else 401)

        async with server(handler) as root:
            ready = await prepare(setup, postgres_url, root)
            module = HTTPSecurityModule()
            assert module.declaration.requires_authentication is False
            ready.service._registry = ModuleRegistry((module,))
            profile = await ready.service.profile(ready.profile)
            await ready.service.update_profile(
                ready.profile,
                ProfileDefinition(
                    name=profile.name,
                    settings=profile.settings.model_copy(
                        update={
                            "modules": (
                                ModuleSelection(
                                    module_id=module.declaration.module_id,
                                    configuration=(
                                        Setting(key="endpoints", value=(ready.endpoints[0],)),
                                    ),
                                ),
                            )
                        }
                    ),
                ),
            )
            original = await ready.service.create_scan(
                ready.target,
                profile_id=ready.profile,
                endpoint_ids=ready.endpoints,
                authentication_ids=(ready.authentication,) if references else (),
                acknowledge_active=True,
            )
            historical = original.configuration.modules[0]
            assert historical.requires_authentication is False
            assert historical.max_authentication_profiles is None
            data = original.configuration.model_dump(mode="json")
            for module_data in data["modules"]:
                del module_data["requires_authentication"]
            configuration = ScanSnapshot.model_validate_json(json.dumps(data))
            assert configuration.modules[0].requires_authentication is None
            legacy = replace(original, id=uuid4(), configuration=configuration)
            async with assessment_transaction(ready.service._options) as repository:
                await repository.create_scan(legacy)
            # Change only the live prerequisite after capturing the anonymous plan.
            # Existing authentication UUIDs must not authorize this declaration change.
            if current_required:
                module.declaration = module.declaration.model_copy(
                    update={
                        "capabilities": (
                            *module.declaration.capabilities,
                            Capability.SELECTED_AUTHENTICATION,
                        )
                    }
                )
                ready.service._registry = ModuleRegistry((module,))
                with pytest.raises(ExecutionDenied):
                    await ready.service.execute(ready.target, legacy.id, options=OPTIONS)
                assert hits == [] and not await ready.service.tasks(ready.target, legacy.id)
                assert (
                    await ready.service.scan(ready.target, legacy.id)
                ).status == ScanStatus.FAILED
            else:
                result = await ready.service.execute(ready.target, legacy.id, options=OPTIONS)
                assert result.status == ScanStatus.COMPLETED
                assert hits == [("OPTIONS", False), ("GET", False)]
            with _connect(postgres_url) as db:
                assert db.execute(
                    "SELECT configuration_snapshot FROM scans WHERE id=%s", (legacy.id,)
                ).fetchone() == (data,)
            assert (
                await ready.service.scan(ready.target, legacy.id)
            ).configuration == configuration

    asyncio.run(exercise())


@pytest.mark.parametrize("failure_at", [1, 2])
def test_transport_failure_on_either_exchange_is_an_error(
    setup: AssessmentSetup, postgres_url: URL, failure_at: int
) -> None:
    async def exercise() -> None:
        hits = []
        outside_hits = []

        async def outside_handler(request: web.Request) -> web.Response:
            outside_hits.append(request.method)
            return web.Response()

        async def handler(request: web.Request) -> web.Response:
            hits.append(request.method)
            if len(hits) == failure_at:
                return web.Response(status=302, headers={"Location": outside_root + "private"})
            return web.Response(status=401)

        async with server(outside_handler) as outside_root, server(handler) as root:
            ready = await prepare(setup, postgres_url, root)
            scan = await ready.scan()
            await ready.service.execute(ready.target, scan.id, options=OPTIONS)
            (task,) = await ready.service.tasks(ready.target, scan.id)
            (check,) = await ready.service.checks(ready.target, scan.id, task.id)
            assert hits == ["GET"] * failure_at
            assert outside_hits == []
            assert check.observation.status == Outcome.ERROR
            assert check.observation.result.reason == ResultReason.TRANSPORT_ERROR
            assert (
                check.observation.result.http_status is None
                and check.observation.result.authenticated_http_status is None
            )

    asyncio.run(exercise())


@pytest.mark.parametrize(
    ("budget", "task_budget", "redirect"), [(1, 20, False), (20, 1, False), (3, 20, True)]
)
@pytest.mark.parametrize("modern", [False, True])
def test_budgets_prevent_incomplete_comparisons(
    setup: AssessmentSetup,
    postgres_url: URL,
    budget: int,
    task_budget: int,
    redirect: bool,
    modern: bool,
) -> None:
    async def exercise() -> None:
        hits = []

        async def handler(request: web.Request) -> web.Response:
            hits.append(request.method)
            if redirect and not request.query:
                return web.Response(status=302, headers={"Location": "/a?hop=1"})
            return web.Response(status=200 if request.headers.get("Authorization") else 401)

        async with server(handler) as root:
            ready = await prepare(setup, postgres_url, root, budget=budget, task_budget=task_budget)
            scan = await ready.scan(modern=modern)
            await ready.service.execute(ready.target, scan.id, options=OPTIONS)
            (task,) = await ready.service.tasks(ready.target, scan.id)
            (check,) = await ready.service.checks(ready.target, scan.id, task.id)
            assert hits == ["GET"] * min(budget, task_budget)
            assert check.observation.status == Outcome.SKIPPED
            assert check.observation.result.reason == ResultReason.BUDGET_EXHAUSTED
            assert (
                check.observation.result.http_status is None
                and check.observation.result.authenticated_http_status is None
            )

    asyncio.run(exercise())


@pytest.mark.parametrize("cause", ["cancel", "revoke", "lease", "profile-deleted"])
@pytest.mark.parametrize("modern", [False, True])
def test_execution_control_between_requests_preserves_incomplete_work(
    setup: AssessmentSetup,
    postgres_url: URL,
    monkeypatch: pytest.MonkeyPatch,
    cause: str,
    modern: bool,
) -> None:
    async def exercise() -> None:
        between, release = asyncio.Event(), asyncio.Event()
        original_get = _HTTP.get
        hits = []

        async def get(
            http: _HTTP, endpoint_id: UUID, *, authentication_id: UUID | None = None
        ) -> ResponseMetadata:
            if authentication_id is not None:
                between.set()
                await release.wait()
            return await original_get(http, endpoint_id, authentication_id=authentication_id)

        monkeypatch.setattr(_HTTP, "get", get)

        async def handler(request: web.Request) -> web.Response:
            hits.append(request.headers.get("Authorization") is not None)
            return web.Response(status=200 if hits[-1] else 401)

        async with server(handler) as root:
            ready = await prepare(setup, postgres_url, root)
            scan = await ready.scan(modern=modern)
            work = asyncio.create_task(
                ready.service.execute(ready.target, scan.id, options=OPTIONS)
            )
            replacement = uuid4()

            def replace_owner() -> None:
                with _connect(postgres_url) as db:
                    db.execute(
                        "UPDATE scan_executions SET owner_token=%s WHERE scan_id=%s",
                        (replacement, scan.id),
                    )

            try:
                async with asyncio.timeout(15):
                    await between.wait()
                    if cause == "profile-deleted":
                        await Authentication.from_workspace("assessment").delete(
                            ready.authentication
                        )
                        release.set()
                    elif cause == "lease":
                        await asyncio.to_thread(replace_owner)
                    else:
                        await ready.service.cancel(ready.target, scan.id, revoke=cause == "revoke")
                    if cause == "cancel":
                        assert (await work).status == ScanStatus.CANCELLED
                    else:
                        with pytest.raises(LeaseLost if cause == "lease" else ExecutionDenied):
                            await work
                    (task,) = await ready.service.tasks(ready.target, scan.id)
                    assert not await ready.service.checks(ready.target, scan.id, task.id)
                    assert hits == [False]
                    with _connect(postgres_url) as db:
                        assert db.execute(
                            "SELECT owner_token FROM scan_executions WHERE scan_id=%s", (scan.id,)
                        ).fetchone() == (replacement if cause == "lease" else None,)
                    if cause == "lease":
                        assert (
                            await ready.service.scan(ready.target, scan.id)
                        ).status == ScanStatus.RUNNING
                        assert task.status == TaskStatus.RUNNING
                        with _connect(postgres_url) as db:
                            db.execute(
                                "UPDATE scan_executions SET "
                                "acquired_at=now()-interval '3 minutes', "
                                "heartbeat_at=now()-interval '2 minutes', "
                                "expires_at=now()-interval '1 minute' WHERE scan_id=%s",
                                (scan.id,),
                            )
                        release.set()
                        result = await ready.service.execute(
                            ready.target, scan.id, resume=True, options=OPTIONS
                        )
                        assert result.status == ScanStatus.COMPLETED and hits == [
                            False,
                            False,
                            True,
                        ]
                        assert (
                            await ready.service.task(ready.target, scan.id, task.id)
                        ).attempt_count == 2
                        assert len(await ready.service.checks(ready.target, scan.id, task.id)) == 1
                    elif cause != "cancel":
                        assert (
                            await ready.service.scan(ready.target, scan.id)
                        ).status == ScanStatus.FAILED
            finally:
                release.set()
                work.cancel()
                await asyncio.gather(work, return_exceptions=True)

    asyncio.run(exercise())


def test_profile_modification_blocks_authenticated_redirects(
    setup: AssessmentSetup,
    postgres_url: URL,
) -> None:
    async def exercise() -> None:
        entered, release = asyncio.Event(), asyncio.Event()
        hits = []

        async def handler(request: web.Request) -> web.Response:
            hits.append(request.headers.get("Authorization") is not None)
            if hits[-1]:
                entered.set()
                await release.wait()
                return web.Response(status=302, headers={"Location": "/a?private-redirect=1"})
            return web.Response(status=401)

        async with server(handler) as root:
            ready = await prepare(setup, postgres_url, root)
            scan = await ready.scan()
            work = asyncio.create_task(
                ready.service.execute(ready.target, scan.id, options=OPTIONS)
            )
            try:
                async with asyncio.timeout(15):
                    await entered.wait()
                    await Authentication.from_workspace("assessment").update(
                        str(ready.authentication),
                        credentials=Credentials(
                            AuthMethod.BEARER, (("token", "replacement-token"),)
                        ),
                    )
                    release.set()
                    assert (await work).status == ScanStatus.COMPLETED
                assert hits == [False, True]
                (task,) = await ready.service.tasks(ready.target, scan.id)
                (check,) = await ready.service.checks(ready.target, scan.id, task.id)
                assert check.observation.status == Outcome.ERROR
                assert check.observation.result.reason == ResultReason.TRANSPORT_ERROR
                assert "replacement-token" not in repr(check)
            finally:
                release.set()
                work.cancel()
                await asyncio.gather(work, return_exceptions=True)

    asyncio.run(exercise())


async def abandoned_task(ready: Prepared, scan: Scan) -> ScanTask:
    service = ready.service
    await service.transition_scan(ready.target, scan.id, ScanStatus.QUEUED)
    await service.transition_scan(ready.target, scan.id, ScanStatus.RUNNING)
    task = await service.create_task(
        ready.target, scan.id, MODULE_ID, endpoint_id=ready.endpoints[0]
    )
    return await service.transition_task(ready.target, scan.id, task.id, TaskStatus.RUNNING)


@pytest.mark.parametrize("completed", [False, True])
def test_resume_preserves_comparisons_and_durable_exhaustion(
    setup: AssessmentSetup,
    postgres_url: URL,
    completed: bool,
) -> None:
    async def exercise() -> None:
        consumed = 2 if completed else 1
        ready = await prepare(setup, postgres_url, "http://127.0.0.1:9/", budget=consumed)
        scan = await ready.scan()
        task = await abandoned_task(ready, scan)
        previous = None
        if completed:
            now = datetime.now(UTC)
            outcome, result = compare_access(401, 200)
            previous = await ready.service.create_check(
                ready.target,
                scan.id,
                task.id,
                CheckObservation(
                    check_key=MODULE_ID,
                    status=outcome,
                    result=result,
                    started_at=now,
                    completed_at=now,
                ),
            )
        async with execution_transaction(ready.service._options, uuid4()) as repository:
            await repository.acquire(scan.owner, scan.id, 30)
            for _ in range(consumed):
                await repository.reserve_request(scan.owner, scan.id, task.id)
            await repository.release(scan.owner, scan.id)
        resumed = await ready.service.execute(ready.target, scan.id, resume=True, options=OPTIONS)
        assert resumed.status == ScanStatus.COMPLETED
        (check,) = await ready.service.checks(ready.target, scan.id, task.id)
        if completed:
            assert check == previous
        else:
            assert check.observation.status == Outcome.SKIPPED
            assert check.observation.result.reason == ResultReason.BUDGET_EXHAUSTED
        assert (await ready.service.task(ready.target, scan.id, task.id)).attempt_count == 2
        with _connect(postgres_url) as db:
            assert db.execute(
                "SELECT requests_used FROM scan_executions WHERE scan_id=%s", (scan.id,)
            ).fetchone() == (consumed,)

    asyncio.run(exercise())
