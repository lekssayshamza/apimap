"""Real CLI and PostgreSQL coverage for assessment profile management."""

import asyncio
import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from sqlalchemy.engine import URL
from test_assessment import AssessmentSetup
from test_assessment import setup as setup
from test_authentication_access import TOKEN, prepare
from test_postgres import _connect
from test_postgres import postgres_url as postgres_url
from typer.testing import CliRunner

import apimap.cli.commands.profiles as profile_cli
from apimap.application.assessment import Assessment, StalePlan, StaleProfile
from apimap.application.assessment_execution import AssessmentExecutor
from apimap.cli.app import create_app
from apimap.domain.assessment.modules import BUILTIN_REGISTRY, ModuleRegistry, Setting
from apimap.domain.assessment.profiles import (
    CustomProfile,
    ModuleSelection,
    ProfileDefinition,
    copy_builtin,
)
from apimap.domain.assessment.scans import (
    CheckObservation,
    CheckResult,
    ExecutionContext,
    Outcome,
    ResultReason,
    Scan,
    ScanStatus,
    TaskStatus,
)
from apimap.domain.catalog import Project
from apimap.infrastructure.database.assessment_repository import AssessmentRepository
from apimap.infrastructure.database.auth_repository import AuthRepository
from apimap.shared.exceptions import DatabaseError, ExitCode, InputError

pytestmark = pytest.mark.postgres
runner = CliRunner()


def test_profile_cli_lifecycle_scope_and_reusable_definition(
    setup: AssessmentSetup, tmp_path: Path
) -> None:
    app = create_app()
    service = Assessment.from_workspace("assessment")
    file = tmp_path / "definition.json"
    definition = copy_builtin("safe", "[red] Headers :warning:").model_dump(mode="json")
    definition["description"] = "[green] literal description :warning:"
    definition["settings"]["modules"] = [
        {"module_id": "http-methods-security-headers", "configuration": []}
    ]
    file.write_text(json.dumps(definition))

    def cli(*args: str, project: str = "assessment") -> tuple[int, str, str]:
        result = runner.invoke(app, ["--project", project, "profile", *args])
        return result.exit_code, result.stdout, result.stderr

    assert cli("create", "--file", str(file))[0] == 0
    (created,) = asyncio.run(service.profiles())
    profile_id = str(created.id)
    listing = cli("list", "--kind", "all", "--format", "json")
    assert listing[0] == 0
    assert [item["id"] for item in json.loads(listing[1])["profiles"]] == [
        "safe",
        "standard",
        "thorough",
        profile_id,
    ]
    code, text, _ = cli("show", profile_id)
    assert code == 0
    assert "[red] Headers :warning:" in text
    assert "[green] literal description :warning:" in text
    assert "Requested concurrency" in text
    show = cli("show", profile_id, "--format", "json")
    assert show[0] == 0 and show == cli("show", profile_id, "--format", "json")
    data = json.loads(show[1])
    assert data["schema_version"] == 1
    assert data["profile"]["compatibility"]["compatible"]
    first_revision = data["profile"]["revision"]
    assert first_revision.endswith("Z") and len(first_revision.split(".")[1]) == 7
    assert data["profile"]["definition"]["settings"]["modules"][0]["configuration"] == [
        {"key": "endpoints", "value": []}
    ]
    file.write_text(json.dumps(data["profile"]["definition"]))
    assert cli("create", "--file", str(file))[0] == ExitCode.INVALID_INPUT
    assert cli("show", profile_id, project="other")[0] == ExitCode.INVALID_INPUT
    assert (
        cli(
            "update",
            profile_id,
            "--file",
            str(file),
            "--if-revision",
            first_revision,
            project="other",
        )[0]
        == ExitCode.INVALID_INPUT
    )
    assert (
        cli(
            "delete",
            profile_id,
            "--confirm",
            profile_id,
            "--if-revision",
            first_revision,
            project="other",
        )[0]
        == ExitCode.INVALID_INPUT
    )
    other = cli("list", "--kind", "custom", "--format", "json", project="other")
    assert json.loads(other[1])["profiles"] == []

    assert cli("copy", "safe", "safe")[0] == 0
    custom_preset = next(p for p in asyncio.run(service.profiles()) if p.name == "safe")
    named = cli("show", "safe", "--format", "json")
    assert json.loads(named[1])["profile"]["kind"] == "builtin"
    assert cli("update", "safe", "--file", str(file), "--if-revision", first_revision)[0] == 2
    assert cli("delete", "safe")[0] == 2
    assert custom_preset.settings.modules == ()

    replacement = data["profile"]["definition"]
    replacement["name"] = "Updated"
    file.write_text(json.dumps(replacement))
    assert cli("update", profile_id, "--file", str(file))[0] == ExitCode.INVALID_INPUT
    assert cli("update", profile_id, "--file", str(file), "--if-revision", first_revision)[0] == 0
    updated = asyncio.run(service.profile(created.id))
    assert updated.name == "Updated" and updated.updated_at > created.updated_at
    rejected = cli("update", profile_id, "--file", str(file), "--if-revision", first_revision)
    assert rejected[0] == ExitCode.INVALID_INPUT and "Reopen" in rejected[2]

    args = ("delete", profile_id)
    for flags in ((), ("--confirm", profile_id), ("--if-revision", first_revision)):
        rejected = cli(*args, *flags)
        assert rejected[0] == ExitCode.INVALID_INPUT
        assert "both --confirm and --if-revision" in rejected[2]
    assert cli(*args, "--confirm", str(uuid4()), "--if-revision", first_revision)[0] == 2
    assert cli(*args, "--confirm", profile_id, "--if-revision", first_revision)[0] == 2
    assert asyncio.run(service.profile(created.id)) == updated
    revision = json.loads(cli("show", profile_id, "--format", "json")[1])["profile"]["revision"]
    assert cli(*args, "--confirm", profile_id, "--if-revision", revision)[0] == 0
    assert asyncio.run(service.profiles()) == [custom_preset]


def test_cli_keeps_incompatible_profiles_readable_and_never_reads_credentials(
    setup: AssessmentSetup, postgres_url: URL, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    asyncio.run(prepare(setup, postgres_url, "http://127.0.0.1:9/", explicit=False))

    async def unexpected_authentication_access(*_args: object, **_kwargs: object) -> None:
        pytest.fail("Profile and catalog commands must not query authentication or credentials.")

    for method in ("profiles", "encrypted", "encrypted_for_owner"):
        monkeypatch.setattr(AuthRepository, method, unexpected_authentication_access)

    stored = asyncio.run(setup.service.create_profile(setup.definition))
    prefix = ["--quiet", "--project", "assessment", "profile"]
    app = create_app()
    shown = runner.invoke(app, [*prefix, "show", str(stored.id), "--format", "json"])
    assert shown.exit_code == 0, shown.output
    data = json.loads(shown.stdout)["profile"]
    assert data["compatibility"] == {
        "compatible": False,
        "diagnostic": "Unknown assessment module ID.",
    }
    assert data["definition"]["settings"]["modules"][0]["module_id"] == "example-module"
    table = runner.invoke(app, [*prefix, "show", str(stored.id)])
    assert table.exit_code == 0 and "Current module compatibility" in table.stdout
    for result in (
        shown,
        table,
        runner.invoke(app, [*prefix, "list", "--format", "json"]),
        runner.invoke(
            app, ["module", "show", "authentication-access-comparison", "--format", "json"]
        ),
    ):
        assert result.exit_code == 0, result.output
        assert TOKEN not in result.output
        assert "private-profile-name" not in result.output
        assert not {"encrypted_credentials", "credential_id", "ciphertext"} & set(
            result.output.split('"')
        )

    file = tmp_path / "bad.json"
    file.write_text(json.dumps(data["definition"]))
    rejected = runner.invoke(
        app,
        [*prefix, "update", str(stored.id), "--file", str(file), "--if-revision", data["revision"]],
    )
    assert (
        rejected.exit_code == ExitCode.INVALID_INPUT
        and "Unknown assessment module ID" in rejected.stderr
    )
    data["definition"]["settings"]["modules"] = [
        {
            "module_id": "http-methods-security-headers",
            "configuration": [{"key": "endpoints", "value": True}],
        }
    ]
    file.write_text(json.dumps(data["definition"]))
    rejected = runner.invoke(app, [*prefix, "create", "--file", str(file)])
    assert rejected.exit_code == ExitCode.INVALID_INPUT and "option" in rejected.stderr
    file.write_text('{"client_secret":"private-value","client_secret":"other"}')
    rejected = runner.invoke(app, [*prefix, "create", "--file", str(file)])
    assert rejected.exit_code == ExitCode.INVALID_INPUT and "private-value" not in rejected.output
    assert asyncio.run(setup.service.profile(stored.id)) == stored


def test_application_write_revalidates_preconstructed_options(setup: AssessmentSetup) -> None:
    async def exercise() -> None:
        service = setup.service
        profile = await service.create_profile(setup.definition)
        valid = profile.settings.modules[0]
        repeated = Setting(key="enabled", value=True)
        invalid = valid.model_copy(update={"configuration": (repeated, repeated)})
        definition = profile.model_copy(
            update={"settings": profile.settings.model_copy(update={"modules": (invalid,)})}
        )
        with pytest.raises(InputError, match="schema or bounds"):
            await service.update_profile(
                profile.id, definition, expected_revision=profile.updated_at
            )
        assert await service.profile(profile.id) == profile

    asyncio.run(exercise())


@pytest.mark.parametrize(
    ("response", "expected_code"),
    [
        ("", ExitCode.CANCELLED),
        ("\n", ExitCode.CANCELLED),
        ("partial", ExitCode.CANCELLED),
        ("wrong\n", ExitCode.INVALID_INPUT),
        ("interrupt", ExitCode.CANCELLED),
        ("stale", ExitCode.INVALID_INPUT),
        ("exact", ExitCode.SUCCESS),
    ],
)
def test_interactive_delete_review_requires_a_full_line_and_current_revision(
    setup: AssessmentSetup, monkeypatch: pytest.MonkeyPatch, response: str, expected_code: ExitCode
) -> None:
    profile = asyncio.run(setup.service.copy_profile("safe", "Delete fixture"))
    app = create_app()

    def terminal() -> bool:
        if response in {"stale", "interrupt"}:

            def answer(_size: int) -> str:
                if response == "interrupt":
                    raise KeyboardInterrupt
                # Another writer can take the lock while the prompt is open.
                asyncio.run(setup.service.update_profile(profile.id, profile))
                return f"{profile.id}\n"

            monkeypatch.setattr(sys.stdin, "readline", answer)
        return True

    monkeypatch.setattr(profile_cli, "_can_confirm_interactively", terminal)
    answer = (
        f"{profile.id}\n"
        if response == "exact"
        else str(profile.id)
        if response == "partial"
        else response
    )
    result = runner.invoke(
        app,
        ["--quiet", "--project", "assessment", "profile", "delete", str(profile.id)],
        input=answer,
    )
    assert result.exit_code == expected_code, result.output
    assert str(profile.id) in result.stdout and "Delete fixture" in result.stdout
    assert (
        profile.updated_at.isoformat(timespec="microseconds").replace("+00:00", "Z")
        in result.stdout
    )
    rows = asyncio.run(setup.service.profiles())
    if response == "stale":
        assert rows[0].updated_at > profile.updated_at and "Reopen" in result.stderr
    else:
        assert rows == ([] if response == "exact" else [profile])


@pytest.mark.parametrize("delete", [False, True])
def test_concurrent_profile_mutations_share_one_expected_revision(
    setup: AssessmentSetup, postgres_url: URL, monkeypatch: pytest.MonkeyPatch, delete: bool
) -> None:
    async def exercise() -> None:
        service = setup.service
        profile = await service.create_profile(setup.definition)
        definition = copy_builtin("safe", "First update")
        staged, contender, release = asyncio.Event(), asyncio.Event(), asyncio.Event()
        update, project = AssessmentRepository.update_profile, AssessmentRepository.project

        async def stage(
            repository: AssessmentRepository,
            project_id: UUID,
            profile_id: UUID,
            definition: ProfileDefinition,
        ) -> CustomProfile:
            result = await update(repository, project_id, profile_id, definition)
            staged.set()
            await release.wait()
            return result

        async def observe(
            repository: AssessmentRepository, identifier: str | UUID, *, write: bool = False
        ) -> Project | None:
            if write and staged.is_set():
                contender.set()
            return await project(repository, identifier, write=write)

        monkeypatch.setattr(AssessmentRepository, "update_profile", stage)
        monkeypatch.setattr(AssessmentRepository, "project", observe)
        revision = profile.updated_at
        async with asyncio.timeout(10), asyncio.TaskGroup() as group:
            first = group.create_task(
                service.update_profile(profile.id, definition, expected_revision=revision)
            )
            await staged.wait()

            async def second() -> None:
                with pytest.raises(StaleProfile, match="Reopen"):
                    if delete:
                        await service.delete_profile(profile.id, expected_revision=revision)
                    else:
                        await service.update_profile(
                            profile.id, profile, expected_revision=revision
                        )

            pending = group.create_task(second())
            await contender.wait()
            await _wait_for_database_lock(postgres_url)
            assert not pending.done()
            release.set()
        current = await service.profile(profile.id)
        assert current == first.result() and current.updated_at > revision

    asyncio.run(exercise())


async def _wait_for_database_lock(url: URL) -> None:
    def blocked() -> bool:
        with _connect(url) as db:
            return db.execute(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE "
                "datname = current_database() AND cardinality(pg_blocking_pids(pid)) > 0)"
            ).fetchone() == (True,)

    while not await asyncio.to_thread(blocked):
        pass


@pytest.mark.parametrize("accept_first", [False, True])
def test_profile_mutation_and_plan_acceptance_serialize(
    setup: AssessmentSetup, postgres_url: URL, monkeypatch: pytest.MonkeyPatch, accept_first: bool
) -> None:
    async def exercise() -> None:
        service, target = setup.service, setup.target_id
        profile = await service.create_profile(setup.definition)
        plan = await service.resolve_plan(
            target, profile_id=profile.id, endpoint_ids=(setup.endpoint_id,)
        )
        staged, contender, release = asyncio.Event(), asyncio.Event(), asyncio.Event()
        update, insert = (
            AssessmentRepository.update_profile,
            AssessmentRepository._insert_accepted_plan,
        )
        project = AssessmentRepository.project

        async def stage_update(
            repository: AssessmentRepository,
            project_id: UUID,
            profile_id: UUID,
            definition: ProfileDefinition,
        ) -> CustomProfile:
            result = await update(repository, project_id, profile_id, definition)
            if not accept_first:
                staged.set()
                await release.wait()
            return result

        async def stage_accept(repository: AssessmentRepository, scan: Scan) -> None:
            await insert(repository, scan)
            if accept_first:
                staged.set()
                await release.wait()

        async def observe(
            repository: AssessmentRepository, identifier: str | UUID, *, write: bool = False
        ) -> Project | None:
            if write and staged.is_set():
                contender.set()
            return await project(repository, identifier, write=write)

        monkeypatch.setattr(AssessmentRepository, "update_profile", stage_update)
        monkeypatch.setattr(AssessmentRepository, "_insert_accepted_plan", stage_accept)
        monkeypatch.setattr(AssessmentRepository, "project", observe)

        async def accept() -> Scan | None:
            if accept_first:
                return await service.create_scan_from_plan(plan, confirmed_digest=plan.digest())
            with pytest.raises(StalePlan):
                await service.create_scan_from_plan(plan, confirmed_digest=plan.digest())
            return None

        async def replace() -> CustomProfile:
            return await service.update_profile(
                profile.id, copy_builtin("safe", "Changed"), expected_revision=profile.updated_at
            )

        async with asyncio.timeout(10), asyncio.TaskGroup() as group:
            first = group.create_task(accept() if accept_first else replace())
            await staged.wait()
            second = group.create_task(replace() if accept_first else accept())
            await contender.wait()
            await _wait_for_database_lock(postgres_url)
            assert not second.done()
            release.set()
        if accept_first:
            (stored,) = await service.scans(target)
            assert stored == first.result()
            assert stored.configuration == plan.configuration
            stored.verify_authorization_receipt()
        else:
            assert await service.scans(target) == []
            with _connect(postgres_url) as db:
                for table in ("scans", "scan_tasks", "scan_executions"):
                    assert db.execute(f"SELECT count(*) FROM {table}").fetchone() == (0,)

    asyncio.run(exercise())


@pytest.mark.parametrize("delete", [False, True])
def test_profile_write_rolls_back_after_flush(
    setup: AssessmentSetup, monkeypatch: pytest.MonkeyPatch, delete: bool
) -> None:
    async def exercise() -> None:
        service = setup.service
        profile = await service.copy_profile("safe", "Rollback fixture")
        update, remove = AssessmentRepository.update_profile, AssessmentRepository.delete_profile

        async def fail_update(
            repository: AssessmentRepository,
            project_id: UUID,
            profile_id: UUID,
            definition: ProfileDefinition,
        ) -> CustomProfile:
            await update(repository, project_id, profile_id, definition)
            raise DatabaseError("Injected failure after flush.")

        async def fail_delete(
            repository: AssessmentRepository,
            project_id: UUID,
            profile_id: UUID,
        ) -> None:
            await remove(repository, project_id, profile_id)
            await repository._session.flush()
            raise DatabaseError("Injected failure after flush.")

        monkeypatch.setattr(AssessmentRepository, "update_profile", fail_update)
        monkeypatch.setattr(AssessmentRepository, "delete_profile", fail_delete)
        with pytest.raises(DatabaseError, match="after flush"):
            if delete:
                await service.delete_profile(profile.id, expected_revision=profile.updated_at)
            else:
                await service.update_profile(
                    profile.id,
                    copy_builtin("safe", "Replacement"),
                    expected_revision=profile.updated_at,
                )
        assert await service.profile(profile.id) == profile

    asyncio.run(exercise())


class _HeaderContractFixture:
    """Record a benign observation through the executor without target I/O."""

    declaration = BUILTIN_REGISTRY.get("http-methods-security-headers")

    async def execute(self, context: ExecutionContext) -> None:
        now = datetime.now(UTC)
        context.results.add(
            CheckObservation(
                check_key="http-methods",
                status=Outcome.PASSED,
                result=CheckResult(reason=ResultReason.EXPECTATION_MET, http_status=200),
                started_at=now,
                completed_at=now,
            )
        )


def test_profile_update_and_delete_preserve_v1_v2_tasks_and_receipts(
    setup: AssessmentSetup, postgres_url: URL, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def exercise() -> None:
        executor = AssessmentExecutor(
            setup.service._paths,
            setup.service._options,
            "assessment",
            registry=ModuleRegistry((_HeaderContractFixture(),)),
        )
        target = setup.target_id
        module_id = _HeaderContractFixture.declaration.module_id
        original = setup.definition.model_copy(
            update={
                "settings": setup.definition.settings.model_copy(
                    update={"modules": (ModuleSelection(module_id=module_id),)}
                )
            }
        )
        profile = await executor.create_profile(original)
        endpoint_ids = (setup.endpoint_id,)
        legacy = await executor.create_scan(
            target, profile_id=profile.id, endpoint_ids=endpoint_ids
        )
        plan = await executor.resolve_plan(target, profile_id=profile.id, endpoint_ids=endpoint_ids)
        modern = await executor.create_scan_from_plan(plan, confirmed_digest=plan.digest())
        started = [await executor.execute(target, scan.id) for scan in (legacy, modern)]
        assert all(scan.status == ScanStatus.COMPLETED for scan in started)
        assert (
            started[0].configuration.format_version is None
            and started[0].authorization.receipt is None
        )
        assert started[1].configuration.format_version == 2
        tasks_and_checks = []
        for scan in started:
            (task,) = await executor.tasks(target, scan.id)
            (check,) = await executor.checks(target, scan.id, task.id)
            assert task.status == TaskStatus.COMPLETED
            assert check.observation.check_key == "http-methods"
            tasks_and_checks.append((task, check))

        class EarlierClock:
            @staticmethod
            def now(_tz: object) -> datetime:
                return profile.updated_at - timedelta(days=1)

        monkeypatch.setattr(
            "apimap.infrastructure.database.assessment_repository.datetime", EarlierClock
        )
        revised = await executor.update_profile(
            profile.id,
            copy_builtin("standard", "Historical change"),
            expected_revision=profile.updated_at,
        )
        assert revised.updated_at == profile.updated_at + timedelta(microseconds=1)
        for scan in started:
            assert await executor.scan(target, scan.id) == scan
        await executor.delete_profile(profile.id, expected_revision=revised.updated_at)

        for scan, (task, check) in zip(started, tasks_and_checks, strict=True):
            historical = await executor.scan(target, scan.id)
            assert historical.assessment_profile_id is None
            assert historical.configuration == scan.configuration
            assert historical.configuration.custom_profile_id == profile.id
            assert historical.configuration.settings == profile.settings
            assert historical.authorization == scan.authorization
            historical.verify_authorization_receipt()
            assert await executor.tasks(target, scan.id) == [task]
            assert await executor.checks(target, scan.id, task.id) == [check]

    asyncio.run(exercise())
