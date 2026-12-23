"""Assessment use cases and ownership constraints on PostgreSQL."""

import json
from asyncio import gather, run
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from uuid import UUID, uuid4

import pytest
from alembic import command
from conftest import DeclarationOnlyModule
from psycopg import errors
from pydantic import ValidationError
from sqlalchemy import Connection
from sqlalchemy.engine import URL
from test_postgres import _connect, _revision
from test_postgres import postgres_url as postgres_url

from apimap.application.assessment import Assessment
from apimap.application.catalog import Catalog
from apimap.application.inventory import Inventory
from apimap.domain.assessment.modules import ModuleRegistry
from apimap.domain.assessment.profiles import ModuleSelection, ProfileDefinition, builtin_profile
from apimap.domain.assessment.scans import (
    CheckObservation,
    CheckResult,
    ErrorCode,
    Outcome,
    ResultReason,
    ScanSnapshot,
    ScanStatus,
    TaskStatus,
)
from apimap.domain.endpoints import ReviewStatus
from apimap.domain.scope import Category, Effect
from apimap.infrastructure.database.assessment_repository import assessment_transaction
from apimap.infrastructure.database.migration import migration_config, upgrade_database
from apimap.infrastructure.database.session import DatabaseOptions, open_database
from apimap.infrastructure.workspace import resolve_workspace
from apimap.shared.exceptions import DatabaseError, InputError

pytestmark = pytest.mark.postgres


@dataclass(frozen=True)
class AssessmentSetup:
    service: Assessment
    catalog: Catalog
    project_id: UUID
    other_project_id: UUID
    target_id: UUID
    other_target_id: UUID
    foreign_target_id: UUID
    endpoint_id: UUID
    other_endpoint_id: UUID
    definition: ProfileDefinition


@pytest.fixture
def setup(postgres_url: URL, assessment_module: DeclarationOnlyModule) -> AssessmentSetup:
    async def prepare() -> AssessmentSetup:
        options = DatabaseOptions(postgres_url, 5, 1, 0)
        await upgrade_database(options)
        catalog = Catalog.from_workspace("assessment")
        project = await catalog.create_project("Assessment", "assessment")
        other_project = await catalog.create_project("Other", "other")
        target = await catalog.create_target("api", "https://example.test/", None, False)
        other_target = await catalog.create_target(
            "other", "https://other.example.test/", None, False
        )
        foreign_target = await Catalog.from_workspace("other").create_target(
            "api", "https://foreign.example.test/", None, False
        )
        inventory = Inventory.from_workspace("assessment")
        endpoint = (await inventory.add("api", "GET", "/ready")).endpoint
        other_endpoint = (await inventory.add("other", "GET", "/ready")).endpoint
        await inventory.review(endpoint.id, ReviewStatus.APPROVED)
        await inventory.review(other_endpoint.id, ReviewStatus.APPROVED)
        service = Assessment(
            resolve_workspace(),
            options,
            "assessment",
            registry=ModuleRegistry((assessment_module,)),
        )
        settings = builtin_profile("safe").settings.model_copy(
            update={
                "modules": (ModuleSelection(module_id="example-module"),),
            }
        )
        definition = ProfileDefinition(name="Custom", settings=settings)
        return AssessmentSetup(
            service,
            catalog,
            project.id,
            other_project.id,
            target.id,
            other_target.id,
            foreign_target.id,
            endpoint.id,
            other_endpoint.id,
            definition,
        )

    return run(prepare())


def test_profiles_are_project_owned_and_scans_keep_history(
    setup: AssessmentSetup, postgres_url: URL
) -> None:
    auth_id, other_auth_id = uuid4(), uuid4()
    with _connect(postgres_url) as db:
        for auth, target in ((auth_id, setup.target_id), (other_auth_id, setup.other_target_id)):
            db.execute(
                "INSERT INTO auth_profiles (id, project_id, target_id, name, method) "
                "VALUES (%s, %s, %s, 'fixture-only', 'bearer')",
                (auth, setup.project_id, target),
            )

    async def exercise() -> None:
        service = setup.service
        profile = await service.create_profile(setup.definition)
        assert await service.profile(profile.id) == profile
        copy = await service.copy_profile("safe", "  Another  ")
        assert copy.name == "Another" and copy.settings == builtin_profile("safe").settings
        assert await service.profiles() == [copy, profile]
        with pytest.raises(InputError, match="already exists"):
            await service.create_profile(setup.definition)
        with pytest.raises(InputError, match="already exists"):
            await service.update_profile(profile.id, copy)
        other = Assessment.from_workspace("other")
        with pytest.raises(InputError, match="No such assessment profile"):
            await other.profile(profile.id)
        with pytest.raises(InputError, match="No such assessment profile"):
            await other.update_profile(profile.id, setup.definition)
        with pytest.raises(InputError, match="No such assessment profile"):
            await other.delete_profile(profile.id)
        foreign_profile = await other.copy_profile("safe", "Custom")
        with pytest.raises(InputError, match="No such assessment profile"):
            await service.create_scan(setup.target_id, profile_id=foreign_profile.id)
        assert profile.project_id == setup.project_id
        first_rule = await setup.catalog.add_rule(
            "api", Effect.ALLOW, Category.PATH, "/ready", None
        )
        with pytest.raises(InputError, match="approved, and be in scope"):
            await service.create_scan(
                setup.target_id, profile_id=profile.id, endpoint_ids=(setup.other_endpoint_id,)
            )
        with pytest.raises(InputError, match="authentication references"):
            await service.create_scan(
                setup.target_id, profile_id=profile.id, authentication_ids=(other_auth_id,)
            )
        with pytest.raises(InputError, match="acknowledgment"):
            await service.create_scan(setup.target_id, builtin="thorough")
        active = await service.create_scan(
            setup.other_target_id, builtin="thorough", acknowledge_active=True
        )
        assert active.authorization.active_acknowledged_at == active.created_at
        scan = await service.create_scan(
            setup.target_id,
            profile_id=profile.id,
            endpoint_ids=(setup.endpoint_id,),
            authentication_ids=(auth_id,),
        )
        assert scan.configuration.settings == profile.settings
        assert scan.configuration.modules[0].version == "1.2.3"
        assert scan.configuration.authentication_ids == (auth_id,)
        assert "fixture-only" not in scan.configuration.model_dump_json()
        assert scan.authorization.scope.rules[0].id == first_rule.id
        revised = await service.update_profile(
            profile.id, ProfileDefinition(name="Edited", settings=copy.settings)
        )
        assert revised.id == profile.id and revised.updated_at >= profile.updated_at
        await setup.catalog.add_rule("api", Effect.EXCLUDE, Category.PATH, "/ready", None)
        with pytest.raises(InputError, match="approved, and be in scope"):
            await service.create_scan(
                setup.target_id, profile_id=profile.id, endpoint_ids=(setup.endpoint_id,)
            )
        await service.delete_profile(profile.id)
        historical = await service.scan(setup.target_id, scan.id)
        assert historical.assessment_profile_id is None
        assert historical.configuration == scan.configuration
        assert historical.authorization == scan.authorization
        assert await service.scans(setup.target_id) == [historical]
        assert await service.scans(setup.other_target_id) == [active]
        with pytest.raises(InputError, match="scan history"):
            await setup.catalog.prepare_deletion(target="api")

    run(exercise())


def test_scan_insert_validates_snapshot_and_writes_only_v1(
    setup: AssessmentSetup, postgres_url: URL
) -> None:
    async def exercise() -> None:
        scan = await setup.service.create_scan(setup.target_id, builtin="safe")
        original = scan.configuration.model_dump(mode="json")
        modern = ScanSnapshot.model_validate_json(
            json.dumps(
                original
                | {
                    "format_version": 2,
                    "references": {
                        "source": {
                            "kind": "builtin",
                            "definition_digest": "0" * 64,
                            "revision": None,
                        },
                        "endpoints": [],
                        "authentication": [],
                    },
                }
            )
        )
        malformed = scan.configuration.model_copy(update={"format_version": 3})
        options = DatabaseOptions(postgres_url, 5, 1, 0)
        async with assessment_transaction(options) as repository:
            with pytest.raises(InputError, match="require a V1"):
                await repository.create_scan(replace(scan, id=uuid4(), configuration=modern))
            with pytest.raises(ValidationError, match="Unsupported assessment snapshot"):
                await repository.create_scan(replace(scan, id=uuid4(), configuration=malformed))
        with _connect(postgres_url) as db:
            assert db.execute("SELECT configuration_snapshot FROM scans").fetchall() == [
                (original,)
            ]

    run(exercise())


def test_task_and_check_lifecycle_and_concurrent_duplicate_writes(setup: AssessmentSetup) -> None:
    async def exercise() -> None:
        service = setup.service
        profile = await service.create_profile(setup.definition)
        scan = await service.create_scan(
            setup.target_id, profile_id=profile.id, endpoint_ids=(setup.endpoint_id,)
        )
        with pytest.raises(InputError, match="No such assessment scan"):
            await service.create_task(setup.other_target_id, scan.id, "example-module")
        with pytest.raises(InputError, match="task subject"):
            await service.create_task(
                setup.target_id,
                scan.id,
                "example-module",
                endpoint_id=setup.other_endpoint_id,
            )
        task, duplicate = await gather(
            *(
                service.create_task(
                    setup.target_id, scan.id, "example-module", endpoint_id=setup.endpoint_id
                )
                for _ in range(2)
            )
        )
        assert task == duplicate
        target_task = await service.create_task(setup.target_id, scan.id, "example-module")
        assert target_task.endpoint_id is None
        assert await service.tasks(setup.target_id, scan.id) == [task, target_task]
        assert await service.task(setup.target_id, scan.id, task.id) == task
        with pytest.raises(InputError, match="Invalid scan"):
            await service.transition_scan(setup.target_id, scan.id, ScanStatus.RUNNING)
        await service.transition_scan(setup.target_id, scan.id, ScanStatus.QUEUED)
        await service.transition_scan(setup.target_id, scan.id, ScanStatus.RUNNING)
        task = await service.transition_task(setup.target_id, scan.id, task.id, TaskStatus.RUNNING)
        await service.transition_task(setup.target_id, scan.id, target_task.id, TaskStatus.SKIPPED)
        assert task.attempt_count == 1 and task.started_at is not None
        observation = CheckObservation(
            check_key="example-check",
            status=Outcome.PASSED,
            result=CheckResult(reason=ResultReason.EXPECTATION_MET, http_status=200),
            started_at=task.started_at,
            completed_at=datetime.now(UTC),
        )
        with pytest.raises(InputError, match="absent"):
            await service.create_check(
                setup.target_id,
                scan.id,
                task.id,
                observation.model_copy(update={"check_key": "undeclared"}),
            )
        first, repeat = await gather(
            *(
                service.create_check(setup.target_id, scan.id, task.id, observation)
                for _ in range(2)
            )
        )
        assert first == repeat
        with pytest.raises(InputError, match="different recorded outcome"):
            await service.create_check(
                setup.target_id,
                scan.id,
                task.id,
                observation.model_copy(update={"completed_at": datetime.now(UTC)}),
            )
        assert await service.check(setup.target_id, scan.id, task.id, "example-check") == first
        assert await service.checks(setup.target_id, scan.id, task.id) == [first]
        await service.transition_task(setup.target_id, scan.id, task.id, TaskStatus.COMPLETED)
        await service.transition_scan(setup.target_id, scan.id, ScanStatus.COMPLETED)
        assert await service.create_check(setup.target_id, scan.id, task.id, observation) == first
        with pytest.raises(InputError, match="Invalid scan"):
            await service.transition_scan(
                setup.target_id, scan.id, ScanStatus.FAILED, error=ErrorCode.INTERNAL
            )
        with pytest.raises(InputError, match="No such assessment task"):
            await service.checks(setup.target_id, scan.id, uuid4())

    run(exercise())


def test_scan_completion_requires_terminal_tasks_on_that_scan(setup: AssessmentSetup) -> None:
    async def exercise() -> None:
        service = setup.service
        target_id = setup.target_id
        profile = await service.create_profile(setup.definition)
        scan = await service.create_scan(
            target_id, profile_id=profile.id, endpoint_ids=(setup.endpoint_id,)
        )
        task = await service.create_task(target_id, scan.id, "example-module")
        endpoint_task = await service.create_task(
            target_id, scan.id, "example-module", endpoint_id=setup.endpoint_id
        )
        other_scan = await service.create_scan(target_id, profile_id=profile.id)
        other_task = await service.create_task(target_id, other_scan.id, "example-module")
        await service.transition_scan(target_id, scan.id, ScanStatus.QUEUED)
        running = await service.transition_scan(target_id, scan.id, ScanStatus.RUNNING)

        with pytest.raises(InputError, match="pending or running tasks"):
            await service.transition_scan(target_id, scan.id, ScanStatus.COMPLETED)
        assert await service.scan(target_id, scan.id) == running

        await service.transition_task(target_id, scan.id, endpoint_task.id, TaskStatus.SKIPPED)
        await service.transition_task(target_id, scan.id, task.id, TaskStatus.RUNNING)
        with pytest.raises(InputError, match="pending or running tasks"):
            await service.transition_scan(target_id, scan.id, ScanStatus.COMPLETED)
        assert await service.scan(target_id, scan.id) == running

        await service.transition_task(target_id, scan.id, task.id, TaskStatus.FAILED)
        completed = await service.transition_scan(target_id, scan.id, ScanStatus.COMPLETED)
        assert completed.status == ScanStatus.COMPLETED
        assert completed.completed_at is not None
        assert await service.scan(target_id, scan.id) == completed
        assert await service.task(target_id, other_scan.id, other_task.id) == other_task

    run(exercise())


def test_postgres_enforces_assessment_constraints(
    postgres_url: URL, setup: AssessmentSetup
) -> None:
    async def prepare() -> tuple[UUID, UUID, UUID]:
        service = setup.service
        profile = await service.create_profile(setup.definition)
        scan = await service.create_scan(setup.target_id, profile_id=profile.id)
        task = await service.create_task(setup.target_id, scan.id, "example-module")
        return profile.id, scan.id, task.id

    profile_id, scan_id, task_id = run(prepare())
    with _connect(postgres_url) as db:
        with pytest.raises(errors.ForeignKeyViolation, match="fk_scans_profile"):
            db.execute(
                "INSERT INTO scans "
                "(id, project_id, target_id, assessment_profile_id, mode, status, "
                "configuration_snapshot, authorization_context) "
                "SELECT gen_random_uuid(), %s, %s, %s, mode, status, "
                "configuration_snapshot, authorization_context FROM scans WHERE id = %s",
                (setup.other_project_id, setup.foreign_target_id, profile_id, scan_id),
            )
        with pytest.raises(errors.ForeignKeyViolation, match="fk_scans_target"):
            db.execute(
                "INSERT INTO scans (id, project_id, target_id, mode, status, "
                "configuration_snapshot, authorization_context) "
                "SELECT gen_random_uuid(), %s, target_id, mode, status, "
                "configuration_snapshot, authorization_context FROM scans WHERE id = %s",
                (setup.other_project_id, scan_id),
            )
        with pytest.raises(errors.CheckViolation, match="ck_scans_status"):
            db.execute("UPDATE scans SET status = 'bogus' WHERE id = %s", (scan_id,))
        with pytest.raises(errors.CheckViolation, match="immutable"):
            db.execute("UPDATE scans SET configuration_snapshot = '{}' WHERE id = %s", (scan_id,))
        with pytest.raises(errors.CheckViolation, match="ck_scans_authorization"):
            db.execute(
                "INSERT INTO scans (id, project_id, target_id, mode, status, "
                "configuration_snapshot, authorization_context) "
                "SELECT gen_random_uuid(), project_id, target_id, mode, status, "
                "configuration_snapshot, '[]' FROM scans WHERE id = %s",
                (scan_id,),
            )
        for invalid in ("'[]'::jsonb", "jsonb_build_object('x', repeat('a', 131072))"):
            with pytest.raises(errors.CheckViolation, match="ck_assessment_profiles_configuration"):
                db.execute(
                    f"UPDATE assessment_profiles SET configuration = {invalid} WHERE id = %s",
                    (profile_id,),
                )
        with pytest.raises(errors.CheckViolation, match="ck_scan_tasks_subject"):
            db.execute("UPDATE scan_tasks SET kind = 'endpoint' WHERE id = %s", (task_id,))
        with pytest.raises(errors.CheckViolation, match="ck_scan_tasks_status"):
            db.execute("UPDATE scan_tasks SET attempt_count = 2 WHERE id = %s", (task_id,))
        with pytest.raises(errors.ForeignKeyViolation, match="fk_scan_tasks_scan"):
            db.execute(
                "UPDATE scan_tasks SET target_id = %s WHERE id = %s",
                (setup.other_target_id, task_id),
            )
        with pytest.raises(errors.ForeignKeyViolation, match="fk_scan_tasks_endpoint"):
            db.execute(
                "UPDATE scan_tasks SET endpoint_id = %s, kind = 'endpoint', "
                "task_key = module_id || '@' || module_version || ':endpoint:' || %s WHERE id = %s",
                (setup.other_endpoint_id, str(setup.other_endpoint_id), task_id),
            )
        with pytest.raises(errors.UniqueViolation, match="uq_scan_tasks_key"):
            db.execute(
                "INSERT INTO scan_tasks (id, project_id, target_id, scan_id, kind, "
                "module_id, module_version, task_key, status, attempt_count) "
                "SELECT gen_random_uuid(), project_id, target_id, scan_id, kind, "
                "module_id, module_version, task_key, status, attempt_count "
                "FROM scan_tasks WHERE id = %s",
                (task_id,),
            )
        insert_check = (
            "INSERT INTO check_executions (id, project_id, target_id, scan_id, scan_task_id, "
            "module_id, module_version, check_key, status, result, started_at, completed_at) "
            "SELECT gen_random_uuid(), project_id, target_id, scan_id, id, module_id, %s, "
            "'example-check', %s, %s, now(), now() FROM scan_tasks WHERE id = %s"
        )
        result = '{"reason":"expectation-met"}'
        with pytest.raises(errors.ForeignKeyViolation, match="fk_check_executions_task"):
            db.execute(insert_check, ("1.2.4", "passed", result, task_id))
        with pytest.raises(errors.CheckViolation, match="ck_check_executions_status"):
            db.execute(insert_check, ("1.2.3", "bogus", result, task_id))
        with pytest.raises(errors.CheckViolation, match="ck_check_executions_result"):
            db.execute(insert_check, ("1.2.3", "passed", "[]", task_id))
        with pytest.raises(errors.CheckViolation, match="ck_check_executions_result"):
            db.execute(
                insert_check,
                ("1.2.3", "passed", '{"reason":"expectation-met","body":"fixture"}', task_id),
            )
        db.execute(insert_check, ("1.2.3", "passed", result, task_id))
        with pytest.raises(errors.ForeignKeyViolation, match="fk_check_executions_task"):
            db.execute(
                "UPDATE check_executions SET target_id = %s WHERE scan_task_id = %s",
                (setup.other_target_id, task_id),
            )
        with pytest.raises(errors.UniqueViolation, match="uq_check_executions_key"):
            db.execute(insert_check, ("1.2.3", "passed", result, task_id))
        db.execute(
            "UPDATE scans SET status = 'cancelled', completed_at = now() WHERE id = %s", (scan_id,)
        )
        with pytest.raises(errors.CheckViolation, match="Terminal assessment scans are immutable"):
            db.execute("UPDATE scans SET status = 'failed' WHERE id = %s", (scan_id,))


def test_migration_preserves_catalog_and_refuses_populated_downgrade(postgres_url: URL) -> None:
    options = DatabaseOptions(postgres_url, 5, 1, 0)

    async def migrate(*, downgrade: bool) -> None:
        with migration_config() as config:

            def apply(connection: Connection) -> None:
                config.attributes["connection"] = connection
                if downgrade:
                    command.downgrade(config, "0006_authentication")
                else:
                    command.upgrade(config, "0006_authentication")

            async with (
                open_database(options) as database,
                database.connection() as connection,
                connection.begin(),
            ):
                await connection.run_sync(apply)

    run(migrate(downgrade=False))
    catalog = Catalog.from_workspace("legacy")
    project = run(catalog.create_project("Legacy", "legacy"))
    target = run(catalog.create_target("api", "https://example.test/", None, False))
    run(upgrade_database(options))
    assert _revision(postgres_url) == "0012_authentication_redirects"
    run(migrate(downgrade=True))
    assert _revision(postgres_url) == "0006_authentication"
    with _connect(postgres_url) as db:
        assert db.execute("SELECT id FROM projects").fetchone() == (project.id,)
        assert db.execute("SELECT to_regclass('scans')").fetchone() == (None,)
    run(upgrade_database(options))
    service = Assessment.from_workspace("legacy")
    profile = run(service.copy_profile("safe", "Custom"))
    scan = run(service.create_scan(target.id, profile_id=profile.id))
    run(service.delete_profile(profile.id))
    with pytest.raises(DatabaseError):
        run(migrate(downgrade=True))
    assert _revision(postgres_url) == "0012_authentication_redirects"
    assert run(service.scan(target.id, scan.id)).configuration == scan.configuration
