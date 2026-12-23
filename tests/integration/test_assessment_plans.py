"""Version 2 acceptance and execution against real project and scan locks."""

import asyncio
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta, tzinfo
from uuid import UUID, uuid4

import pytest
from aiohttp import web
from psycopg import errors
from psycopg.types.json import Jsonb
from sqlalchemy.engine import URL
from test_assessment import AssessmentSetup
from test_assessment import setup as setup
from test_authentication_access import OPTIONS, TOKEN, Prepared, prepare
from test_http_security import server
from test_postgres import _connect
from test_postgres import postgres_url as postgres_url

import apimap.application.assessment_execution as execution
import apimap.application.authentication as authentication
from apimap.application.assessment_execution import _HTTP, AssessmentExecutor, _ExecutionStop
from apimap.application.authentication import Authentication
from apimap.application.inventory import Inventory
from apimap.assessment.authentication_access import AuthenticationAccessComparisonModule
from apimap.domain.assessment.execution import ExecutionDenied, ExecutionOptions, LeaseLost
from apimap.domain.assessment.modules import ModuleRegistry, ResponseMetadata, TaskKind
from apimap.domain.assessment.scans import (
    AuthenticationReferencePin,
    CheckExecution,
    CheckObservation,
    ConfirmationMethod,
    ErrorCode,
    ExecutionContext,
    ResolvedPlan,
    Scan,
    ScanStatus,
    TaskStatus,
)
from apimap.domain.authentication import AuthMethod, Credentials, Profile
from apimap.domain.catalog import Project, TargetContext
from apimap.domain.endpoints import ReviewStatus
from apimap.domain.scope import Category, Effect
from apimap.infrastructure.credential_crypto import CredentialIdentity, EncryptedCredential, unseal
from apimap.infrastructure.database.assessment_repository import (
    AssessmentRepository,
    assessment_transaction,
)
from apimap.infrastructure.database.auth_repository import AuthRepository
from apimap.infrastructure.database.execution_repository import (
    ExecutionRepository,
)
from apimap.shared.exceptions import DatabaseError, InputError

pytestmark = pytest.mark.postgres


async def resolve(ready: Prepared) -> ResolvedPlan:
    return await ready.service.resolve_plan(
        ready.target,
        profile_id=ready.profile,
        endpoint_ids=ready.endpoints,
        authentication_ids=(ready.authentication,),
    )


async def accept(ready: Prepared, plan: ResolvedPlan | None = None) -> Scan:
    plan = plan or await resolve(ready)
    return await ready.service.create_scan_from_plan(
        plan, confirmed_digest=plan.digest(), acknowledge_active=True
    )


@pytest.mark.parametrize("method", tuple(ConfirmationMethod))
def test_exact_reviewed_plan_receipt_and_immutability(
    setup: AssessmentSetup, postgres_url: URL, method: ConfirmationMethod
) -> None:
    async def exercise() -> None:
        ready = await prepare(setup, postgres_url, "http://127.0.0.1:9/")
        plan = await resolve(ready)
        profile = await Authentication.from_workspace("assessment").show(str(ready.authentication))
        references = plan.configuration.references
        assert (
            references is not None and references.authentication[0].revision == profile.updated_at
        )
        for value in (plan.model_dump_json(), repr(plan), plan.canonical_bytes().decode()):
            assert TOKEN not in value and "private-profile-name" not in value
        assert plan.digest() == (await resolve(ready)).digest()
        assert ResolvedPlan.model_validate_json(plan.model_dump_json()) == plan

        async def review(reviewed: ResolvedPlan) -> str:
            assert reviewed == plan
            # This takes the exclusive project lock. It must be available while review runs.
            await setup.catalog.create_target(
                "additional", "https://another.example.test/", None, False
            )
            return reviewed.digest()

        if method == ConfirmationMethod.INTERACTIVE:
            async with asyncio.timeout(10):
                scan = await ready.service.confirm_plan_interactively(plan, review)
        else:
            scan = await ready.service.create_scan_from_plan(
                plan,
                confirmed_digest=plan.digest(),
                acknowledge_active=True,
                explicit_flag=method == ConfirmationMethod.EXPLICIT_FLAG,
            )
        receipt = scan.authorization.receipt
        assert receipt is not None
        assert receipt.method == method and receipt.version == 1
        assert receipt.plan_digest == plan.digest()
        assert receipt.accepted_at == scan.created_at == scan.authorization.active_acknowledged_at

        with _connect(postgres_url) as db:
            assert db.execute(
                "SELECT configuration_snapshot, authorization_context FROM scans WHERE id=%s",
                (scan.id,),
            ).fetchone() == (
                plan.configuration.model_dump(mode="json"),
                scan.authorization.model_dump(mode="json"),
            )
            with pytest.raises(errors.CheckViolation, match="snapshots are immutable"):
                db.execute("UPDATE scans SET configuration_snapshot='{}' WHERE id=%s", (scan.id,))
            with pytest.raises(errors.CheckViolation, match="snapshots are immutable"):
                db.execute("UPDATE scans SET authorization_context='{}' WHERE id=%s", (scan.id,))

        # A real accepted V2 scan cannot be repurposed as a repository insertion.
        async with assessment_transaction(ready.service._options) as repository:
            with pytest.raises(InputError, match="Accept V2 plans explicitly"):
                await repository.create_scan(scan)
            with pytest.raises(InputError, match="exclusive project lock"):
                await repository._insert_accepted_plan(scan)
            with pytest.raises(LeaseLost):
                await repository.transition_scan(scan.owner, scan.id, ScanStatus.QUEUED, None)

    asyncio.run(exercise())


@pytest.mark.parametrize(
    "change",
    [
        "profile",
        "scope",
        "approval",
        "endpoint-path",
        "endpoint-method",
        "missing-endpoint",
        "auth-revision",
        "auth-method",
        "auth-deletion",
        "contract",
        "module-version",
        "target",
        "review-digest",
        "reviewed-plan",
        "execution-policy",
    ],
)
def test_plan_acceptance_rejects_stale_or_different_plans_atomically(
    setup: AssessmentSetup, postgres_url: URL, change: str
) -> None:
    async def exercise() -> None:
        ready = await prepare(setup, postgres_url, "http://127.0.0.1:9/")
        plan = await resolve(ready)
        digest = plan.digest()
        auth = Authentication.from_workspace("assessment")
        if change == "profile":
            profile = await ready.service.profile(ready.profile)
            await ready.service.update_profile(
                profile.id, profile.model_copy(update={"description": "new"})
            )
        elif change == "scope":
            await setup.catalog.add_rule(
                str(ready.target), Effect.EXCLUDE, Category.PATH, "/else", None
            )
        elif change == "approval":
            await Inventory.from_workspace("assessment").review(
                ready.endpoints[0], ReviewStatus.REJECTED
            )
        elif change == "auth-revision":
            await auth.update(str(ready.authentication), description="revised")
        elif change == "auth-deletion":
            await auth.delete(ready.authentication)
        elif change == "target":
            await setup.catalog.archive_target(str(ready.target))
        elif change == "review-digest":
            digest = "1" * 64
        elif change == "reviewed-plan":
            plan = plan.model_copy(
                update={"scope": plan.scope.model_copy(update={"allow_loopback": False})}
            )
        elif change == "execution-policy":
            configuration = plan.configuration
            ceilings = configuration.ceilings
            assert ceilings is not None
            policy = ceilings.http.model_copy(update={"max_headers": ceilings.http.max_headers - 1})
            plan = ResolvedPlan.model_validate(
                plan.model_copy(
                    update={
                        "configuration": configuration.model_copy(
                            update={"ceilings": ceilings.model_copy(update={"http": policy})}
                        )
                    }
                )
            )
            digest = plan.digest()
        elif change in {"contract", "module-version"}:
            module = AuthenticationAccessComparisonModule()
            module.declaration = module.declaration.model_copy(
                update={"checks": ("new-check",)} if change == "contract" else {"version": "1.0.1"}
            )
            ready.service._registry = ModuleRegistry((module,))
        else:
            query = {
                "endpoint-path": "UPDATE endpoints SET path='/changed' WHERE id=%s",
                "endpoint-method": "UPDATE endpoints SET method='HEAD' WHERE id=%s",
                "missing-endpoint": "DELETE FROM endpoints WHERE id=%s",
                "auth-method": "UPDATE auth_profiles SET method='basic' WHERE id=%s",
            }[change]
            with _connect(postgres_url) as db:
                if change == "missing-endpoint":
                    db.execute(
                        "DELETE FROM endpoint_sources WHERE endpoint_id=%s",
                        (ready.endpoints[0],),
                    )
                db.execute(
                    query,
                    (ready.authentication if change == "auth-method" else ready.endpoints[0],),
                )
        with pytest.raises(InputError, match=r"stale|does not match"):
            await ready.service.create_scan_from_plan(
                plan, confirmed_digest=digest, acknowledge_active=True
            )
        with _connect(postgres_url) as db:
            assert db.execute("SELECT count(*) FROM scans").fetchone() == (0,)
            assert db.execute("SELECT count(*) FROM scan_tasks").fetchone() == (0,)

    asyncio.run(exercise())


def test_acceptance_waits_for_exclusive_authentication_update(
    setup: AssessmentSetup, postgres_url: URL, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def exercise() -> None:
        ready = await prepare(setup, postgres_url, "http://127.0.0.1:9/")
        plan = await resolve(ready)
        staging, entered_acceptance, release = asyncio.Event(), asyncio.Event(), asyncio.Event()
        write = AuthRepository.update_profile
        lookup = AssessmentRepository.project

        async def update(
            repository: AuthRepository,
            profile: Profile,
            encrypted: EncryptedCredential | None = None,
        ) -> Profile:
            updated = await write(repository, profile, encrypted)
            staging.set()
            await release.wait()
            return updated

        async def project(
            repository: AssessmentRepository, identifier: str | UUID, *, write: bool = False
        ) -> Project | None:
            if write:
                entered_acceptance.set()
            return await lookup(repository, identifier, write=write)

        monkeypatch.setattr(AuthRepository, "update_profile", update)
        monkeypatch.setattr(AssessmentRepository, "project", project)
        auth = Authentication.from_workspace("assessment")
        pending_update = asyncio.create_task(auth.update(str(ready.authentication), role="changed"))
        async with asyncio.timeout(10):
            await staging.wait()
            pending_acceptance = asyncio.create_task(accept(ready, plan))
            await entered_acceptance.wait()
            assert not pending_acceptance.done()
            release.set()
            await pending_update
            with pytest.raises(InputError, match="stale"):
                await pending_acceptance
        assert not await ready.service.scans(ready.target)

    asyncio.run(exercise())


def test_acceptance_rolls_back_after_snapshot_and_receipt_flush(
    setup: AssessmentSetup, postgres_url: URL, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def exercise() -> None:
        ready = await prepare(setup, postgres_url, "http://127.0.0.1:9/")
        insert = AssessmentRepository._insert_accepted_plan

        async def failing_insert(repository: AssessmentRepository, scan: Scan) -> None:
            await insert(repository, scan)
            assert scan.authorization.receipt is not None
            raise DatabaseError("Fixture failure after scan flush.")

        monkeypatch.setattr(AssessmentRepository, "_insert_accepted_plan", failing_insert)
        with pytest.raises(DatabaseError, match="after scan flush"):
            await accept(ready)
        assert not await ready.service.scans(ready.target)

    asyncio.run(exercise())


def test_authentication_revisions_are_monotonic_and_replacement_is_atomic(
    setup: AssessmentSetup, postgres_url: URL, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def exercise() -> None:
        ready = await prepare(setup, postgres_url, "http://127.0.0.1:9/")
        service = Authentication.from_workspace("assessment")
        profile_id = str(ready.authentication)
        original = await service.show(profile_id)
        plan = await resolve(ready)
        observed = original.updated_at

        class MockClock:
            @classmethod
            def now(cls, tz: tzinfo | None = None) -> datetime:
                return observed

        monkeypatch.setattr(authentication, "datetime", MockClock)
        first = await service.update(profile_id, description="metadata update")
        assert first.updated_at == original.updated_at + timedelta(microseconds=1)
        observed -= timedelta(days=1)
        updates = await asyncio.gather(
            service.update(profile_id, role="new role"),
            service.update(
                profile_id,
                credentials=Credentials(AuthMethod.BEARER, (("token", "replacement"),)),
            ),
        )
        second, third = sorted(updated.updated_at for updated in updates)
        assert second == first.updated_at + timedelta(microseconds=1)
        assert third == second + timedelta(microseconds=1)
        assert (await service.show(profile_id)).updated_at == third
        with pytest.raises(InputError, match="stale"):
            await accept(ready, plan)

        with _connect(postgres_url) as db:
            before = db.execute(
                "SELECT nonce, ciphertext, updated_at FROM encrypted_credentials "
                "WHERE profile_id=%s",
                (ready.authentication,),
            ).fetchone()
        assert before is not None and before[2] == updates[1].updated_at
        update = AuthRepository.update_profile

        async def fail_after_update(
            repository: AuthRepository,
            profile: Profile,
            encrypted: EncryptedCredential | None = None,
        ) -> Profile:
            await update(repository, profile, encrypted)
            await repository._session.flush()
            raise DatabaseError("Fixture failure after updating credentials and revision.")

        monkeypatch.setattr(AuthRepository, "update_profile", fail_after_update)
        with pytest.raises(DatabaseError):
            await service.update(
                profile_id,
                credentials=Credentials(AuthMethod.BEARER, (("token", "must-roll-back"),)),
            )
        assert (await service.show(profile_id)).updated_at == third
        with _connect(postgres_url) as db:
            assert (
                db.execute(
                    "SELECT nonce, ciphertext, updated_at FROM encrypted_credentials "
                    "WHERE profile_id=%s",
                    (ready.authentication,),
                ).fetchone()
                == before
            )

    asyncio.run(exercise())


@pytest.mark.parametrize(
    "malformation",
    ["missing", "version", "method", "malformed", "other-plan", "timestamp", "acknowledgment"],
)
def test_v2_execution_rejects_invalid_persisted_receipt(
    setup: AssessmentSetup, postgres_url: URL, malformation: str
) -> None:
    async def exercise() -> None:
        service = AssessmentExecutor.from_workspace("assessment")
        plan = await service.resolve_plan(setup.target_id, builtin="safe")
        accepted = await service.create_scan_from_plan(plan, confirmed_digest=plan.digest())
        authorization = accepted.authorization.model_dump(mode="json")
        receipt = authorization["receipt"]
        if malformation == "missing":
            del authorization["receipt"]
        elif malformation == "version":
            receipt["version"] = True
        elif malformation == "method":
            receipt["method"] = "unverified"
        elif malformation == "malformed":
            receipt["plan_digest"] = "wrong"
        elif malformation == "other-plan":
            other = await service.resolve_plan(setup.other_target_id, builtin="safe")
            receipt["plan_digest"] = other.digest()
        elif malformation == "acknowledgment":
            authorization["active_acknowledged_at"] = receipt["accepted_at"]
        else:
            receipt["accepted_at"] = "2030-01-01T00:00:00.000000Z"
        scan_id = uuid4()
        # Simulate corrupt data already in storage without weakening the update trigger.
        with _connect(postgres_url) as db:
            db.execute(
                "INSERT INTO scans(id,project_id,target_id,mode,status,configuration_snapshot,"
                "authorization_context,created_at) VALUES(%s,%s,%s,'passive','created',%s,%s,%s)",
                (
                    scan_id,
                    setup.project_id,
                    setup.target_id,
                    Jsonb(plan.configuration.model_dump(mode="json")),
                    Jsonb(authorization),
                    accepted.created_at,
                ),
            )
        with pytest.raises(ExecutionDenied, match="receipt"):
            await service.execute(setup.target_id, scan_id)
        with _connect(postgres_url) as db:
            assert db.execute(
                "SELECT count(*) FROM scan_tasks WHERE scan_id=%s", (scan_id,)
            ).fetchone() == (0,)

    asyncio.run(exercise())


@pytest.mark.parametrize(
    ("stage", "network_hits", "decryptions", "checks"),
    [
        ("initial", 0, 0, 0),
        ("resume", 0, 0, 0),
        ("scheduling", 0, 0, 0),
        ("pre-decryption", 1, 0, 0),
        ("redirect", 1, 0, 0),
        ("post-exchange", 2, 1, 0),
        ("observation", 2, 1, 0),
        ("task-completion", 2, 1, 1),
        ("scan-completion", 2, 1, 1),
    ],
)
def test_v2_revision_enforcement_at_execution_boundaries(
    setup: AssessmentSetup,
    postgres_url: URL,
    monkeypatch: pytest.MonkeyPatch,
    stage: str,
    network_hits: int,
    decryptions: int,
    checks: int,
) -> None:
    async def exercise() -> None:
        auth = Authentication.from_workspace("assessment")
        change: Callable[[], Awaitable[None]]
        hits: list[str] = []

        async def handler(request: web.Request) -> web.Response:
            hits.append(request.path)
            if len(hits) == 1 and stage == "redirect":
                await change()
                return web.Response(status=302, headers={"Location": "/other"})
            if len(hits) == 2 and stage == "post-exchange":
                await change()
            return web.Response(status=200 if request.headers.get("Authorization") else 401)

        async with server(handler) as root:
            ready = await prepare(setup, postgres_url, root)
            scan = await accept(ready)

            async def revise() -> None:
                await auth.update(str(ready.authentication), role="changed during execution")

            change = revise
            schedule = AssessmentExecutor._schedule
            get = _HTTP.get

            calls = 0

            def observe_decrypt(
                key: bytes, identity: CredentialIdentity, encrypted: EncryptedCredential
            ) -> Credentials:
                nonlocal calls
                calls += 1
                return unseal(key, identity, encrypted)

            monkeypatch.setattr(execution, "unseal", observe_decrypt)
            if stage in {"initial", "resume"}:
                if stage == "resume":
                    first = uuid4()
                    async with ready.service._transaction(scan.owner, first) as repository:
                        await repository.acquire(scan.owner, scan.id, OPTIONS.lease_seconds)
                        await repository.transition_scan(
                            scan.owner, scan.id, ScanStatus.QUEUED, None
                        )
                        await repository.transition_scan(
                            scan.owner, scan.id, ScanStatus.RUNNING, None
                        )
                        await repository.release(scan.owner, scan.id)
                await change()
            elif stage in {"scheduling", "scan-completion"}:

                async def change_at_schedule(
                    executor: AssessmentExecutor,
                    scan: Scan,
                    token: UUID,
                    stop: _ExecutionStop,
                    options: ExecutionOptions,
                ) -> None:
                    if stage == "scheduling":
                        await change()
                    await schedule(executor, scan, token, stop, options)
                    if stage == "scan-completion":
                        await change()

                monkeypatch.setattr(AssessmentExecutor, "_schedule", change_at_schedule)
            elif stage in {"pre-decryption", "observation"}:

                async def change_at_request(
                    http: _HTTP, id_: UUID, *, authentication_id: UUID | None = None
                ) -> ResponseMetadata:
                    if authentication_id is not None and stage == "pre-decryption":
                        await change()
                    response = await get(http, id_, authentication_id=authentication_id)
                    if authentication_id is not None and stage == "observation":
                        await change()
                    return response

                monkeypatch.setattr(_HTTP, "get", change_at_request)
            elif stage == "task-completion":
                flushed = asyncio.Event()
                execute = AuthenticationAccessComparisonModule.execute
                create_check = ExecutionRepository.create_check

                async def signal_flush(
                    repository: ExecutionRepository,
                    owner: TargetContext,
                    scan_id: UUID,
                    task_id: UUID,
                    observation: CheckObservation,
                ) -> CheckExecution:
                    check = await create_check(repository, owner, scan_id, task_id, observation)
                    flushed.set()
                    return check

                async def change_after_review(
                    module: AuthenticationAccessComparisonModule, context: ExecutionContext
                ) -> None:
                    await execute(module, context)
                    await flushed.wait()
                    await change()

                monkeypatch.setattr(ExecutionRepository, "create_check", signal_flush)
                monkeypatch.setattr(
                    AuthenticationAccessComparisonModule, "execute", change_after_review
                )

            async with asyncio.timeout(15):
                with pytest.raises(ExecutionDenied, match="authentication reference or revision"):
                    await ready.service.execute(
                        ready.target, scan.id, resume=stage == "resume", options=OPTIONS
                    )
            assert len(hits) == network_hits and calls == decryptions
            persisted = await ready.service.scan(ready.target, scan.id)
            assert (
                persisted.status == ScanStatus.FAILED and persisted.error_code == ErrorCode.POLICY
            )
            tasks = await ready.service.tasks(ready.target, scan.id)
            if stage in {"initial", "resume", "scheduling"}:
                assert tasks == []
            else:
                (task,) = tasks
                assert task.status == (
                    TaskStatus.COMPLETED if stage == "scan-completion" else TaskStatus.SKIPPED
                )
                assert len(await ready.service.checks(ready.target, scan.id, task.id)) == checks
            with _connect(postgres_url) as db:
                assert db.execute(
                    "SELECT requests_used, owner_token FROM scan_executions WHERE scan_id=%s",
                    (scan.id,),
                ).fetchone() == (network_hits, None)

    asyncio.run(exercise())


def test_unknown_v1_is_readable_but_cannot_execute(
    setup: AssessmentSetup, postgres_url: URL
) -> None:
    async def exercise() -> None:
        service = AssessmentExecutor(
            setup.service._paths,
            setup.service._options,
            "assessment",
            registry=setup.service._registry,
        )
        definition = await service.create_profile(setup.definition)
        scan = await service.create_scan(setup.target_id, profile_id=definition.id)
        assert scan.configuration.format_version is None and scan.authorization.receipt is None
        assert await service.scan(setup.target_id, scan.id) == scan
        with pytest.raises(ExecutionDenied, match="No verified contract"):
            await service.execute(setup.target_id, scan.id)
        assert not await service.tasks(setup.target_id, scan.id)

    asyncio.run(exercise())


def test_requested_and_effective_concurrency_are_pinned(setup: AssessmentSetup) -> None:
    async def exercise() -> None:
        executor = AssessmentExecutor.from_workspace("assessment")
        plan = await executor.resolve_plan(setup.target_id, builtin="thorough")
        ceilings = plan.configuration.ceilings
        assert ceilings is not None
        assert plan.configuration.settings.limits.max_concurrency == 8
        assert ceilings.max_concurrency == 4
        scan = await executor.create_scan_from_plan(
            plan, confirmed_digest=plan.digest(), acknowledge_active=True
        )
        with pytest.raises(ExecutionDenied, match="concurrency ceiling"):
            await executor.execute(
                setup.target_id, scan.id, options=ExecutionOptions(max_concurrency=2)
            )
        assert (await executor.scan(setup.target_id, scan.id)).status == ScanStatus.CREATED
        assert (await executor.execute(setup.target_id, scan.id)).status == ScanStatus.COMPLETED

    asyncio.run(exercise())


def test_v2_target_module_cannot_request_an_unselected_endpoint(
    setup: AssessmentSetup, postgres_url: URL
) -> None:
    async def exercise() -> None:
        hits = []

        async def handler(request: web.Request) -> web.Response:
            hits.append(request.path)
            return web.Response(status=200)

        async with server(handler) as root:
            ready = await prepare(setup, postgres_url, root)

            class TargetModule(AuthenticationAccessComparisonModule):
                async def execute(self, context: ExecutionContext) -> None:
                    assert {endpoint.id for endpoint in context.approved_endpoints} == {
                        ready.endpoints[0]
                    }
                    await context.http.get(ready.endpoints[1])

            module = TargetModule()
            module.declaration = module.declaration.model_copy(
                update={"task_kinds": (TaskKind.TARGET,)}
            )
            ready.service._registry = ModuleRegistry((module,))
            scan = await accept(ready)
            with pytest.raises(ExecutionDenied, match="outside the task selection"):
                await ready.service.execute(ready.target, scan.id, options=OPTIONS)
            assert hits == []
            (task,) = await ready.service.tasks(ready.target, scan.id)
            assert task.status == TaskStatus.SKIPPED
            assert await ready.service.checks(ready.target, scan.id, task.id) == []

    asyncio.run(exercise())


@pytest.mark.parametrize("boundary", ["credential-read", "observation-flush"])
def test_v2_rechecks_lease_after_credential_read_and_observation_flush(
    setup: AssessmentSetup, postgres_url: URL, monkeypatch: pytest.MonkeyPatch, boundary: str
) -> None:
    async def exercise() -> None:
        async def handler(request: web.Request) -> web.Response:
            return web.Response(status=200 if request.headers.get("Authorization") else 401)

        async with server(handler) as root:
            ready = await prepare(setup, postgres_url, root)
            scan = await accept(ready)
            create = ExecutionRepository.create_check
            read = ExecutionRepository.encrypted_for_reference

            async def expire(repository: ExecutionRepository, owner: TargetContext) -> None:
                control = await repository.control(owner, scan.id)
                now = datetime.now(UTC)
                control.acquired_at = control.heartbeat_at = now - timedelta(seconds=3)
                control.expires_at = now - timedelta(seconds=1)

            async def expire_after_flush(
                repository: ExecutionRepository,
                owner: TargetContext,
                scan_id: UUID,
                task_id: UUID,
                observation: CheckObservation,
            ) -> CheckExecution:
                check = await create(repository, owner, scan_id, task_id, observation)
                await expire(repository, owner)
                return check

            async def expire_after_read(
                repository: ExecutionRepository,
                owner: TargetContext,
                pin: AuthenticationReferencePin,
            ) -> EncryptedCredential:
                encrypted = await read(repository, owner, pin)
                await expire(repository, owner)
                return encrypted

            def deny_decryption(*args: object) -> Credentials:
                pytest.fail("An expired owner must not decrypt the credential.")

            if boundary == "credential-read":
                monkeypatch.setattr(
                    ExecutionRepository, "encrypted_for_reference", expire_after_read
                )
                monkeypatch.setattr(execution, "unseal", deny_decryption)
            else:
                monkeypatch.setattr(ExecutionRepository, "create_check", expire_after_flush)
            with pytest.raises(LeaseLost):
                await ready.service.execute(ready.target, scan.id, options=OPTIONS)
            assert (await ready.service.scan(ready.target, scan.id)).status == ScanStatus.RUNNING
            (task,) = await ready.service.tasks(ready.target, scan.id)
            assert task.status == TaskStatus.RUNNING
            assert not await ready.service.checks(ready.target, scan.id, task.id)
            with _connect(postgres_url) as db:
                assert db.execute(
                    "SELECT requests_used FROM scan_executions WHERE scan_id=%s", (scan.id,)
                ).fetchone() == ((1 if boundary == "credential-read" else 2),)

    asyncio.run(exercise())


def test_v2_heartbeat_database_failure_stops_work_and_preserves_resume(
    setup: AssessmentSetup, postgres_url: URL, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def exercise() -> None:
        waiting, stopped = asyncio.Event(), asyncio.Event()
        get = _HTTP.get
        hits = []

        async def handler(request: web.Request) -> web.Response:
            hits.append(request.path)
            return web.Response(status=401)

        async def hold_authenticated(
            http: _HTTP, endpoint_id: UUID, *, authentication_id: UUID | None = None
        ) -> ResponseMetadata:
            if authentication_id is not None:
                waiting.set()
                try:
                    await asyncio.Event().wait()
                finally:
                    stopped.set()
            return await get(http, endpoint_id, authentication_id=authentication_id)

        async def heartbeat_failure(
            repository: ExecutionRepository, owner: TargetContext, scan_id: UUID, seconds: float
        ) -> None:
            await waiting.wait()
            raise DatabaseError("Fixture heartbeat failure.")

        monkeypatch.setattr(_HTTP, "get", hold_authenticated)
        monkeypatch.setattr(ExecutionRepository, "heartbeat", heartbeat_failure)
        async with server(handler) as root:
            ready = await prepare(setup, postgres_url, root)
            scan = await accept(ready)
            async with asyncio.timeout(10):
                with pytest.raises(DatabaseError, match="heartbeat failure"):
                    await ready.service.execute(ready.target, scan.id, options=OPTIONS)
            assert stopped.is_set() and hits == ["/a"]
            assert (await ready.service.scan(ready.target, scan.id)).status == ScanStatus.RUNNING
            (task,) = await ready.service.tasks(ready.target, scan.id)
            assert task.status == TaskStatus.RUNNING
            assert not await ready.service.checks(ready.target, scan.id, task.id)

    asyncio.run(exercise())


def test_cancelled_invocation_cannot_request_stop_after_v2_lease_takeover(
    setup: AssessmentSetup, postgres_url: URL, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def exercise() -> None:
        started = asyncio.Event()

        async def suspend(
            module: AuthenticationAccessComparisonModule, context: ExecutionContext
        ) -> None:
            started.set()
            await asyncio.Event().wait()

        async def hold_heartbeat(
            executor: AssessmentExecutor,
            scan: Scan,
            token: UUID,
            stop: _ExecutionStop,
            options: ExecutionOptions,
        ) -> None:
            await asyncio.Event().wait()

        monkeypatch.setattr(AuthenticationAccessComparisonModule, "execute", suspend)
        monkeypatch.setattr(AssessmentExecutor, "_heartbeat", hold_heartbeat)
        ready = await prepare(setup, postgres_url, "http://127.0.0.1:9/")
        scan = await accept(ready)
        work = asyncio.create_task(ready.service.execute(ready.target, scan.id, options=OPTIONS))
        replacement = uuid4()
        async with asyncio.timeout(10):
            await started.wait()
            with _connect(postgres_url) as db:
                db.execute(
                    "UPDATE scan_executions SET acquired_at=now()-interval '3 minutes', "
                    "heartbeat_at=now()-interval '2 minutes', expires_at=now()-interval '1 minute' "
                    "WHERE scan_id=%s",
                    (scan.id,),
                )
            async with ready.service._transaction(scan.owner, replacement) as repository:
                await repository.acquire(scan.owner, scan.id, 30)
            work.cancel()
            with pytest.raises(asyncio.CancelledError):
                await work

        async with ready.service._transaction(scan.owner, replacement) as repository:
            control = await repository.control(scan.owner, scan.id)
            assert control.cancel_requested_at is None
            assert control.owner_token == replacement
            assert (await repository.scan(scan.owner, scan.id)).status == ScanStatus.RUNNING
            await repository.release(scan.owner, scan.id)

    asyncio.run(exercise())
