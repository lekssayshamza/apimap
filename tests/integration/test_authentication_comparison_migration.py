"""Upgrade, guarded downgrade, and independent JSONB comparison evidence constraints."""

import asyncio
import json
import runpy
from datetime import UTC, datetime
from pathlib import Path

import pytest
from alembic import command
from psycopg.errors import CheckViolation
from sqlalchemy import CheckConstraint, Connection
from sqlalchemy.engine import URL
from test_assessment import AssessmentSetup
from test_assessment import setup as setup
from test_postgres import _connect, _revision
from test_postgres import postgres_url as postgres_url

from apimap.domain.assessment.authentication_details import AuthenticationDetail
from apimap.domain.assessment.authentication_rules import compare_access
from apimap.domain.assessment.header_details import HeaderDetail
from apimap.domain.assessment.scans import (
    CheckObservation,
    CheckResult,
    Outcome,
    ResultReason,
    ScanStatus,
    TaskStatus,
)
from apimap.domain.endpoints import Method
from apimap.infrastructure.database import assessment_models
from apimap.infrastructure.database.catalog_models import CatalogBase
from apimap.infrastructure.database.migration import migration_config, upgrade_database
from apimap.infrastructure.database.session import open_database
from apimap.shared.exceptions import DatabaseError

pytestmark = pytest.mark.postgres


def test_migration_model_constraint_and_guarded_history(
    setup: AssessmentSetup,
    postgres_url: URL,
) -> None:
    migrations = Path(assessment_models.__file__).parent / "migrations" / "versions"
    previous = runpy.run_path(str(migrations / "0010_http_accuracy.py"))["_RESULT_CHECK"]
    migration = runpy.run_path(str(migrations / "0011_authentication_comparison.py"))
    assert migration["_PREVIOUS_RESULT_CHECK"] == previous
    latest = runpy.run_path(str(migrations / "0012_authentication_redirects.py"))
    assert latest["_PREVIOUS_RESULT_CHECK"] == migration["_RESULT_CHECK"]
    constraint = next(
        constraint
        for constraint in CatalogBase.metadata.tables["check_executions"].constraints
        if isinstance(constraint, CheckConstraint)
        and constraint.name == "ck_check_executions_result"
    )
    assert str(constraint.sqltext) == latest["_RESULT_CHECK"]

    async def exercise() -> None:
        service = setup.service

        async def downgrade() -> None:
            with migration_config() as config:

                def apply(connection: Connection) -> None:
                    config.attributes["connection"] = connection
                    command.downgrade(config, "0010_http_accuracy")

                async with (
                    open_database(service._options) as database,
                    database.connection() as connection,
                    connection.begin(),
                ):
                    await connection.run_sync(apply)

        await downgrade()
        assert _revision(postgres_url) == "0010_http_accuracy"
        profile = await service.create_profile(setup.definition)
        scan = await service.create_scan(setup.target_id, profile_id=profile.id)
        await service.transition_scan(setup.target_id, scan.id, ScanStatus.QUEUED)
        await service.transition_scan(setup.target_id, scan.id, ScanStatus.RUNNING)
        task = await service.create_task(setup.target_id, scan.id, "example-module")
        await service.transition_task(setup.target_id, scan.id, task.id, TaskStatus.RUNNING)
        now = datetime.now(UTC)
        historical = await service.create_check(
            setup.target_id,
            scan.id,
            task.id,
            CheckObservation(
                check_key="example-check",
                status=Outcome.INCONCLUSIVE,
                result=CheckResult(
                    reason=ResultReason.INSUFFICIENT_DATA,
                    detail=HeaderDetail.ALLOW_UNSUPPORTED,
                    advertised_methods=(Method.GET,),
                    http_status=200,
                ),
                started_at=now,
                completed_at=now,
            ),
        )
        outcome, result = compare_access(401, 200)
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
        assert await service.check(setup.target_id, scan.id, task.id, "example-check") == historical
        current = await service.create_check(setup.target_id, scan.id, task.id, observation)
        assert current.observation.result.authenticated_http_status == 200
        with _connect(postgres_url) as db:
            valid = result.model_dump(mode="json")
            invalid_statuses: tuple[object, ...] = (True, "200", 99, 600, 200.5, {}, [])
            for status_field in ("http_status", "authenticated_http_status"):
                for invalid in invalid_statuses:
                    with pytest.raises(CheckViolation):
                        db.execute(
                            "UPDATE check_executions SET result=%s::jsonb WHERE id=%s",
                            (json.dumps(valid | {status_field: invalid}), current.id),
                        )
            invalid_results: tuple[object, ...] = (
                [],
                "private-string",
                200,
                None,
                valid | {"reason": "untrusted-reason"},
                valid | {"detail": "private-detail"},
                valid | {"body": "private-body"},
                valid | {"detail": "x" * 2048},
                valid | {"severity": "low", "confidence": "medium"},
                valid | {"advertised_methods": ["PRIVATE"]},
            )
            for invalid_result in invalid_results:
                with pytest.raises(CheckViolation):
                    db.execute(
                        "UPDATE check_executions SET result=%s::jsonb WHERE id=%s",
                        (json.dumps(invalid_result), current.id),
                    )
            for detail in AuthenticationDetail:
                db.execute(
                    "UPDATE check_executions SET result=%s::jsonb WHERE id=%s",
                    (json.dumps(valid | {"detail": detail.value}), current.id),
                )
        for guarded in (
            valid,
            {key: value for key, value in valid.items() if key != "authenticated_http_status"},
            historical.observation.result.model_dump(mode="json")
            | {"authenticated_http_status": 200},
            historical.observation.result.model_dump(mode="json")
            | {"authenticated_http_status": None},
        ):
            with _connect(postgres_url) as db:
                db.execute(
                    "UPDATE check_executions SET result=%s::jsonb WHERE id=%s",
                    (json.dumps(guarded), current.id),
                )
            with pytest.raises(DatabaseError):
                await downgrade()
            assert _revision(postgres_url) == "0012_authentication_redirects"
            with _connect(postgres_url) as db:
                assert db.execute(
                    "SELECT result FROM check_executions WHERE id=%s", (current.id,)
                ).fetchone() == (guarded,)
        with _connect(postgres_url) as db:
            db.execute("DELETE FROM check_executions WHERE id=%s", (current.id,))
        await downgrade()
        assert _revision(postgres_url) == "0010_http_accuracy"
        assert await service.check(setup.target_id, scan.id, task.id, "example-check") == historical
        await upgrade_database(service._options)
        assert _revision(postgres_url) == "0012_authentication_redirects"
        assert await service.check(setup.target_id, scan.id, task.id, "example-check") == historical

    asyncio.run(exercise())


def test_redirect_diagnostic_requires_upgrade_and_blocks_unsafe_downgrade(
    setup: AssessmentSetup,
    postgres_url: URL,
) -> None:
    async def exercise() -> None:
        service = setup.service

        async def downgrade() -> None:
            with migration_config() as config:

                def apply(connection: Connection) -> None:
                    config.attributes["connection"] = connection
                    command.downgrade(config, "0011_authentication_comparison")

                async with (
                    open_database(service._options) as database,
                    database.connection() as connection,
                    connection.begin(),
                ):
                    await connection.run_sync(apply)

        await downgrade()
        assert _revision(postgres_url) == "0011_authentication_comparison"
        profile = await service.create_profile(setup.definition)
        scan = await service.create_scan(setup.target_id, profile_id=profile.id)
        await service.transition_scan(setup.target_id, scan.id, ScanStatus.QUEUED)
        await service.transition_scan(setup.target_id, scan.id, ScanStatus.RUNNING)
        task = await service.create_task(setup.target_id, scan.id, "example-module")
        await service.transition_task(setup.target_id, scan.id, task.id, TaskStatus.RUNNING)
        now = datetime.now(UTC)
        outcome, result = compare_access(401, 200)
        historical = await service.create_check(
            setup.target_id,
            scan.id,
            task.id,
            CheckObservation(
                check_key="example-check",
                status=outcome,
                result=result,
                started_at=now,
                completed_at=now,
            ),
        )
        outcome, result = compare_access(401, 200, authenticated_redirected=True)
        redirected = CheckObservation(
            check_key="secondary-check",
            status=outcome,
            result=result,
            started_at=now,
            completed_at=now,
        )
        with pytest.raises(DatabaseError):
            await service.create_check(setup.target_id, scan.id, task.id, redirected)
        await upgrade_database(service._options)
        current = await service.create_check(setup.target_id, scan.id, task.id, redirected)
        assert current.observation.status == Outcome.INCONCLUSIVE
        assert current.observation.result.detail == AuthenticationDetail.REDIRECTED
        with _connect(postgres_url) as db:
            for invalid in (
                result.model_dump(mode="json") | {"redirect_url": "https://private.example/"},
                result.model_dump(mode="json")
                | {"detail": AuthenticationDetail.REDIRECTED.value + " https://private.example/"},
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
        assert _revision(postgres_url) == "0011_authentication_comparison"
        assert await service.check(setup.target_id, scan.id, task.id, "example-check") == historical
        await upgrade_database(service._options)
        assert _revision(postgres_url) == "0012_authentication_redirects"
        assert await service.check(setup.target_id, scan.id, task.id, "example-check") == historical

    asyncio.run(exercise())
