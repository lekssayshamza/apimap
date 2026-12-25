"""Exercise plan review through the real CLI and PostgreSQL acceptance path."""

import asyncio
import json
import subprocess
import sys
import sysconfig
from collections.abc import Awaitable, Callable
from dataclasses import replace
from os import close, read, write
from pathlib import Path
from pty import openpty
from select import select
from signal import SIGINT
from time import monotonic
from uuid import UUID

import pytest
from aiohttp import web
from sqlalchemy.engine import URL
from test_assessment import AssessmentSetup
from test_assessment import setup as setup
from test_authentication_access import TOKEN, Prepared, prepare
from test_cli import run_cli
from test_http_security import server
from test_postgres import _connect
from test_postgres import postgres_url as postgres_url
from typer.testing import CliRunner

import apimap.cli.commands.assessment as scan_cli
from apimap.application.assessment_execution import AssessmentExecutor
from apimap.application.inventory import Inventory
from apimap.cli.app import create_app
from apimap.cli.output import OutputOptions
from apimap.domain.assessment.profiles import ExecutionLimits, ProfileDefinition, ProfileSettings
from apimap.domain.assessment.scans import ConfirmationMethod, ResolvedPlan, Scan, ScanStatus
from apimap.domain.endpoints import ReviewStatus
from apimap.domain.scope import Category, Effect
from apimap.shared.exceptions import ExitCode

pytestmark = pytest.mark.postgres


def _args(command: str, target: UUID, *selection: str) -> list[str]:
    return ["--project", "assessment", "scan", command, "--target", str(target), *selection]


def _selection(ready: Prepared) -> tuple[str, ...]:
    return (
        "--profile",
        str(ready.profile),
        *(arg for endpoint in ready.endpoints for arg in ("--endpoint", str(endpoint))),
        "--authentication",
        str(ready.authentication),
    )


def _no_execution(url: URL) -> None:
    with _connect(url) as db:
        for query in (
            "SELECT count(*) FROM scans",
            "SELECT count(*) FROM scan_tasks",
            "SELECT count(*) FROM scan_executions",
        ):
            assert db.execute(query).fetchone() == (0,)


def test_preview_renders_exact_safe_plan_in_both_formats(
    setup: AssessmentSetup, postgres_url: URL
) -> None:
    async def configure() -> tuple[Prepared, ResolvedPlan]:
        ready = await prepare(setup, postgres_url, "http://127.0.0.1:9/", explicit=False)
        inventory = Inventory.from_workspace("assessment")
        route = (await inventory.add("access", "GET", "/literal/:warning:")).endpoint
        await inventory.review(route.id, ReviewStatus.APPROVED)
        ready = replace(ready, endpoints=(*ready.endpoints, route.id))
        profile = await ready.service.profile(ready.profile)
        limits = ExecutionLimits(request_budget=6, task_request_budget=20, max_concurrency=5)
        await ready.service.update_profile(
            profile.id,
            profile.model_copy(
                update={
                    "name": "[blue] Review :warning:",
                    "settings": profile.settings.model_copy(update={"limits": limits}),
                }
            ),
        )
        resolved = await ready.service.resolve_plan(
            ready.target,
            profile_id=ready.profile,
            endpoint_ids=ready.endpoints,
            authentication_ids=(ready.authentication,),
        )
        return ready, resolved

    ready, resolved = asyncio.run(configure())
    args = _args("plan", ready.target, *_selection(ready))
    table = run_cli(*args)
    first = run_cli(*args, "--format", "json")
    second = run_cli(*args, "--format", "json")
    for result in (table, first, second):
        assert result.returncode == 0, result.stderr
        assert resolved.digest() in result.stdout
        assert TOKEN not in result.stdout + result.stderr
        assert "private-profile-name" not in result.stdout + result.stderr
    assert first.stdout == second.stdout
    assert json.loads(first.stdout) == {
        "schema_version": 1,
        "plan_digest": resolved.digest(),
        "plan": resolved.model_dump(mode="json"),
    }
    output = table.stdout
    for value in (
        setup.project_id,
        ready.target,
        ready.authentication,
        *ready.endpoints,
        resolved.scope.root,
        "/{id}",
        "/literal/:warning:",
        "[blue] Review :warning:",
        "loopback",
        "bearer",
        "authentication-access-comparison@1.0.0",
        "Ineligible",
        "Resolved options",
    ):
        assert str(value) in output
    for label, requested, effective in (
        ("Concurrent workers", "5", "4"),
        ("HTTP hop budget per task", "20", "6"),
    ):
        line = next(line for line in output.splitlines() if label in line)
        assert [column.strip() for column in line.split("│")[1:-1]] == [label, requested, effective]
    _no_execution(postgres_url)


def test_previews_distinguish_empty_and_http_ineligible_work(
    setup: AssessmentSetup, postgres_url: URL
) -> None:
    empty = run_cli(*_args("plan", setup.target_id, "--builtin", "safe"))
    assert empty.returncode == 0, empty.stderr
    assert "No endpoints selected" in empty.stdout
    assert "This plan contains no eligible work." in empty.stdout
    ready = asyncio.run(prepare(setup, postgres_url, "http://127.0.0.1:9/", explicit=False))
    template = run_cli(
        *_args(
            "plan",
            ready.target,
            "--profile",
            str(ready.profile),
            "--endpoint",
            str(ready.endpoints[-1]),
            "--authentication",
            str(ready.authentication),
        )
    )
    assert template.returncode == 0, template.stderr
    assert "0 concrete GET endpoint tasks" in template.stdout
    assert "Ineligible" in template.stdout
    assert "Assessment HTTP requires a concrete GET route." in template.stdout
    _no_execution(postgres_url)


@pytest.mark.parametrize("answer", ["n\n", "\n", "maybe\ny\n", ""])
def test_interactive_rejection_never_persists(
    setup: AssessmentSetup, postgres_url: URL, monkeypatch: pytest.MonkeyPatch, answer: str
) -> None:
    monkeypatch.setattr(scan_cli, "_can_review_interactively", lambda: True)
    result = CliRunner().invoke(
        create_app(),
        _args("start", setup.target_id, "--builtin", "safe"),
        input=answer,
    )
    assert result.exit_code == ExitCode.CANCELLED
    assert "[y/N]" in result.stdout
    assert "Plan digest" in result.stdout
    assert "Scan " not in result.stdout
    assert "not authorized" in result.stderr
    _no_execution(postgres_url)


@pytest.mark.parametrize("quiet", [False, True])
def test_interactive_start_accepts_the_rendered_snapshot(
    setup: AssessmentSetup, postgres_url: URL, monkeypatch: pytest.MonkeyPatch, quiet: bool
) -> None:
    monkeypatch.setattr(scan_cli, "_can_review_interactively", lambda: True)
    plan = asyncio.run(setup.service.resolve_plan(setup.target_id, builtin="thorough"))

    _no_execution(postgres_url)
    args = _args("start", setup.target_id, "--builtin", "thorough")
    result = CliRunner().invoke(create_app(), ["--quiet", *args] if quiet else args, input="y\n")
    assert result.exit_code == 0, result.output
    (scan,) = asyncio.run(setup.service.scans(setup.target_id))
    assert scan.status == ScanStatus.COMPLETED and scan.configuration == plan.configuration
    assert scan.authorization.scope == plan.scope
    receipt = scan.authorization.receipt
    assert receipt is not None and receipt.method == ConfirmationMethod.INTERACTIVE
    assert receipt.plan_digest == plan.digest()
    assert "Assessment plan (V2)" in result.stdout and "Execution limits" in result.stdout
    assert result.stdout.index(receipt.plan_digest) < result.stdout.index("[y/N]")
    if quiet:
        assert str(scan.id) not in result.stdout
    else:
        assert result.stdout.index("[y/N]") < result.stdout.index(f"Scan {scan.id}")
        assert f"scan status {setup.target_id} {scan.id}" in result.stdout


def test_no_tty_requires_an_explicit_flag_and_v1_is_opt_in(
    setup: AssessmentSetup, postgres_url: URL
) -> None:
    args = _args("start", setup.target_id, "--builtin", "safe")
    result = run_cli(*args)
    assert result.returncode == ExitCode.INVALID_INPUT
    assert "--confirm-authorized" in result.stderr
    _no_execution(postgres_url)
    result = run_cli(*args, "--confirm-authorized", "--legacy-v1")
    assert result.returncode == 0, result.stderr
    assert "legacy V1 scan" in result.stdout
    (scan,) = asyncio.run(setup.service.scans(setup.target_id))
    assert scan.status == ScanStatus.COMPLETED
    assert scan.configuration.format_version is None and scan.authorization.receipt is None


def test_terminal_input_with_redirected_plan_output_requires_explicit_authorization(
    setup: AssessmentSetup, postgres_url: URL
) -> None:
    script = Path(sysconfig.get_path("scripts")) / "apimap"
    master, slave = openpty()
    try:
        result = subprocess.run(
            [str(script), *_args("start", setup.target_id, "--builtin", "safe")],
            stdin=slave,
            capture_output=True,
            text=True,
            timeout=10,
        )
    finally:
        close(slave)
        close(master)
    assert result.returncode == ExitCode.INVALID_INPUT
    assert "--confirm-authorized" in result.stderr
    assert "[y/N]" not in result.stdout
    _no_execution(postgres_url)


@pytest.mark.parametrize(
    "flags",
    [
        pytest.param((), id="missing-explicit-authorization"),
        pytest.param(("--legacy-v1", "--confirm-authorized"), id="legacy-v1"),
    ],
)
def test_plan_digest_requires_explicit_v2_authorization(
    setup: AssessmentSetup, postgres_url: URL, flags: tuple[str, ...]
) -> None:
    result = run_cli(
        *_args("start", setup.target_id, "--builtin", "safe", "--plan-digest", "0" * 64, *flags)
    )
    assert result.returncode == ExitCode.INVALID_INPUT
    assert "--plan-digest requires V2 execution with --confirm-authorized." in result.stderr
    assert result.stdout == ""
    _no_execution(postgres_url)


@pytest.mark.parametrize("replacement", [False, True])
def test_single_sigint_interrupts_a_real_terminal_prompt(
    setup: AssessmentSetup, postgres_url: URL, replacement: bool
) -> None:
    # Background test runners can inherit SIG_IGN. Simulate an ordinary terminal launch.
    entry_point = (
        "import signal; signal.signal(signal.SIGINT, signal.default_int_handler);"
        "from apimap.main import main; raise SystemExit(main())"
    )
    master, slave = openpty()
    try:
        with subprocess.Popen(
            [
                sys.executable,
                "-c",
                entry_point,
                *_args("start", setup.target_id, "--builtin", "safe"),
            ],
            stdin=slave,
            stdout=slave,
            stderr=slave,
        ) as process:
            output = bytearray()

            def wait_for_prompt(marker: bytes, start: int = 0) -> None:
                deadline = monotonic() + 15
                while marker not in output[start:]:
                    readable, _, _ = select([master], [], [], max(0, deadline - monotonic()))
                    assert readable, "CLI did not show the authorization prompt"
                    output.extend(read(master, 4096))

            try:
                wait_for_prompt(b"[y/N]")
                if replacement:
                    asyncio.run(
                        setup.catalog.add_rule(
                            str(setup.target_id), Effect.EXCLUDE, Category.PATH, "/changed", None
                        )
                    )
                    start = len(output)
                    write(master, b"y\n")
                    wait_for_prompt(b"' to authorize the replacement plan", start)
                    assert output.count(b"Plan digest (SHA-256)") == 2
                process.send_signal(SIGINT)
                assert process.wait(timeout=5) == ExitCode.CANCELLED
            finally:
                if process.poll() is None:
                    process.kill()
    finally:
        close(slave)
        close(master)
    assert b"Plan digest (SHA-256)" in output
    _no_execution(postgres_url)


def test_automation_binds_preview_digest_and_executes_v2(
    setup: AssessmentSetup, postgres_url: URL
) -> None:
    async def exercise() -> None:
        hits = []

        async def handler(request: web.Request) -> web.Response:
            authenticated = request.headers.get("Authorization") is not None
            hits.append((request.method, authenticated))
            return web.Response(status=200 if authenticated else 401)

        async with server(handler) as root:
            ready = await prepare(setup, postgres_url, root)
            selection = _selection(ready)
            preview = await asyncio.to_thread(
                run_cli, *_args("plan", ready.target, *selection), "--format", "json"
            )
            assert preview.returncode == 0, preview.stderr
            data = json.loads(preview.stdout)
            args = _args("start", ready.target, *selection, "--confirm-authorized")
            rejected = await asyncio.to_thread(run_cli, *args, "--plan-digest", "0" * 64)
            assert rejected.returncode == ExitCode.INVALID_INPUT
            assert "does not match" in rejected.stderr and "Scan " not in rejected.stdout
            _no_execution(postgres_url)
            assert hits == []
            accepted = await asyncio.to_thread(
                run_cli, "--quiet", *args, "--plan-digest", data["plan_digest"]
            )
            assert accepted.returncode == 0, accepted.stderr
            assert (
                "Assessment plan (V2)" in accepted.stdout and "Execution limits" in accepted.stdout
            )
            assert data["plan_digest"] in accepted.stdout
            (scan,) = await ready.service.scans(ready.target)
            assert scan.status == ScanStatus.COMPLETED
            assert str(scan.id) not in accepted.stdout
            receipt = scan.authorization.receipt
            assert receipt is not None and receipt.method == ConfirmationMethod.EXPLICIT_FLAG
            assert receipt.plan_digest == data["plan_digest"]
            assert scan.configuration.model_dump(mode="json") == data["plan"]["configuration"]
            assert hits == [("GET", False), ("GET", True)]
            assert TOKEN not in accepted.stdout + accepted.stderr

    asyncio.run(exercise())


@pytest.mark.parametrize(
    ("answers", "changes", "review_count", "acceptance_count", "code"),
    [
        pytest.param("y\ny\n", 1, 2, 1, ExitCode.CANCELLED, id="buffered-y"),
        pytest.param("y\nyes\n", 1, 2, 1, ExitCode.CANCELLED, id="buffered-yes"),
        pytest.param("y\nn\n", 1, 2, 1, ExitCode.CANCELLED, id="decline"),
        pytest.param("y\n\n", 1, 2, 1, ExitCode.CANCELLED, id="empty"),
        pytest.param("y\n", 1, 2, 1, ExitCode.CANCELLED, id="eof"),
        pytest.param(("y", "original"), 1, 2, 1, ExitCode.CANCELLED, id="wrong-digest"),
        pytest.param(("y", "upper"), 1, 2, 1, ExitCode.CANCELLED, id="case-sensitive"),
        pytest.param(("y", "partial"), 1, 2, 1, ExitCode.CANCELLED, id="challenge-without-enter"),
        pytest.param(("y", "current"), 1, 2, 2, ExitCode.SUCCESS, id="fresh-challenge"),
        pytest.param(
            ("y", "current", "previous"), 2, 3, 2, ExitCode.CANCELLED, id="previous-challenge"
        ),
        pytest.param(
            ("y", "current", "current"), 3, 3, 3, ExitCode.INVALID_INPUT, id="retry-limit"
        ),
    ],
)
def test_stale_interactive_plan_requires_fresh_review(
    setup: AssessmentSetup,
    postgres_url: URL,
    monkeypatch: pytest.MonkeyPatch,
    answers: str | tuple[str, ...],
    changes: int,
    review_count: int,
    acceptance_count: int,
    code: ExitCode,
) -> None:
    settings = ProfileSettings(
        mode=setup.definition.settings.mode,
        max_risk=setup.definition.settings.max_risk,
        limits=ExecutionLimits(request_budget=10, max_concurrency=1),
    )
    source = asyncio.run(
        setup.service.create_profile(ProfileDefinition(name="Review fixture", settings=settings))
    )
    original = AssessmentExecutor.confirm_plan_interactively
    reviewed_plans: list[ResolvedPlan] = []
    submitted_digests: list[str | None] = []
    show_plan = scan_cli._show_plan

    def terminal() -> bool:
        if isinstance(answers, tuple):
            responses = iter(answers)

            def answer_prompt() -> str:
                match next(responses):
                    case "original":
                        return f"accept {reviewed_plans[0].digest()[:12]}\n"
                    case "upper":
                        return f"ACCEPT {reviewed_plans[-1].digest()[:12]}\n"
                    case "partial":
                        return f"accept {reviewed_plans[-1].digest()[:12]}"
                    case "previous":
                        return f"accept {reviewed_plans[-2].digest()[:12]}\n"
                    case "current":
                        return f"accept {reviewed_plans[-1].digest()[:12]}\n"
                    case "y":
                        return "y\n"
                    case _:
                        raise AssertionError("Unexpected test response")

            monkeypatch.setattr(sys.stdin, "readline", answer_prompt)
        return True

    def record_display(plan: ResolvedPlan, digest: str, options: OutputOptions) -> None:
        _no_execution(postgres_url)
        reviewed_plans.append(plan)
        show_plan(plan, digest, options)

    async def change_after_review(
        service: AssessmentExecutor,
        plan: ResolvedPlan,
        review: Callable[[ResolvedPlan], Awaitable[str | None]],
    ) -> Scan:
        async def review_and_change(reviewed: ResolvedPlan) -> str | None:
            assert reviewed == reviewed_plans[-1]
            confirmation = await review(reviewed)
            submitted_digests.append(confirmation)
            if len(reviewed_plans) <= changes:
                limits = ExecutionLimits(
                    request_budget=10,
                    max_concurrency=len(reviewed_plans) + 1,
                )
                await service.update_profile(
                    source.id,
                    ProfileDefinition(
                        name=source.name,
                        settings=settings.model_copy(update={"limits": limits}),
                    ),
                )
            return confirmation

        return await original(service, plan, review_and_change)

    monkeypatch.setattr(scan_cli, "_can_review_interactively", terminal)
    monkeypatch.setattr(scan_cli, "_show_plan", record_display)
    monkeypatch.setattr(AssessmentExecutor, "confirm_plan_interactively", change_after_review)
    result = CliRunner().invoke(
        create_app(),
        _args("start", setup.target_id, "--profile", str(source.id)),
        input=answers if isinstance(answers, str) else "",
    )
    assert result.exit_code == code, result.output
    digests = [plan.digest() for plan in reviewed_plans]
    assert len(set(digests)) == review_count
    assert submitted_digests == digests[:acceptance_count]
    assert result.stdout.count("[y/N]") == 1
    assert result.stdout.count("to authorize the replacement plan") == review_count - 1
    assert result.stderr.count("previous confirmation does not carry over") == review_count - 1
    output_reviews = result.stdout.split("Assessment plan (V2)")[1:]
    for position, (output, digest) in enumerate(zip(output_reviews, digests, strict=True), 1):
        prompt = "[y/N]" if position == 1 else f"Type 'accept {digest[:12]}'"
        assert output.index(digest) < output.index(prompt)
        line = next(line for line in output.splitlines() if "Concurrent workers" in line)
        assert [part.strip() for part in line.split("│")[2:-1]] == [str(position)] * 2
    if code == ExitCode.SUCCESS:
        (scan,) = asyncio.run(setup.service.scans(setup.target_id))
        assert scan.configuration == reviewed_plans[-1].configuration
        assert scan.authorization.receipt is not None
        assert scan.authorization.receipt.plan_digest == digests[-1]
    else:
        _no_execution(postgres_url)
        assert "Scan " not in result.stdout
    if code == ExitCode.INVALID_INPUT:
        assert "kept changing" in result.stderr


def test_replacement_resolution_reports_scope_denial_without_retry(
    setup: AssessmentSetup, postgres_url: URL, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = AssessmentExecutor.confirm_plan_interactively
    acceptance_attempts = 0

    async def change_scope_after_review(
        service: AssessmentExecutor,
        plan: ResolvedPlan,
        review: Callable[[ResolvedPlan], Awaitable[str | None]],
    ) -> Scan:
        nonlocal acceptance_attempts
        acceptance_attempts += 1

        async def review_and_exclude(reviewed: ResolvedPlan) -> str | None:
            confirmation = await review(reviewed)
            await setup.catalog.add_rule(
                str(setup.target_id), Effect.EXCLUDE, Category.PATH, "/ready", None
            )
            return confirmation

        return await original(service, plan, review_and_exclude)

    monkeypatch.setattr(scan_cli, "_can_review_interactively", lambda: True)
    monkeypatch.setattr(AssessmentExecutor, "confirm_plan_interactively", change_scope_after_review)
    result = CliRunner().invoke(
        create_app(),
        _args("start", setup.target_id, "--builtin", "safe", "--endpoint", str(setup.endpoint_id)),
        input="y\n",
    )
    assert result.exit_code == ExitCode.INVALID_INPUT
    assert acceptance_attempts == 1
    assert "The reviewed assessment plan is stale." in result.stderr
    assert (
        "Plan endpoints must belong to this target, be approved, and be in scope." in result.stderr
    )
    assert "Traceback" not in result.stderr
    assert result.stdout.count("Plan digest") == 1
    assert "to authorize the replacement plan" not in result.stdout
    _no_execution(postgres_url)


def test_stale_explicit_authorization_has_no_retry(
    setup: AssessmentSetup, postgres_url: URL, monkeypatch: pytest.MonkeyPatch
) -> None:
    accept = AssessmentExecutor.create_scan_from_plan
    calls = 0

    async def change_before_acceptance(
        service: AssessmentExecutor,
        plan: ResolvedPlan,
        *,
        confirmed_digest: str,
        acknowledge_active: bool = False,
        explicit_flag: bool = False,
    ) -> Scan:
        nonlocal calls
        calls += 1
        await setup.catalog.archive_target(str(setup.target_id))
        return await accept(
            service,
            plan,
            confirmed_digest=confirmed_digest,
            acknowledge_active=acknowledge_active,
            explicit_flag=explicit_flag,
        )

    monkeypatch.setattr(AssessmentExecutor, "create_scan_from_plan", change_before_acceptance)
    result = CliRunner().invoke(
        create_app(),
        _args("start", setup.target_id, "--builtin", "safe", "--confirm-authorized"),
    )
    assert result.exit_code == ExitCode.INVALID_INPUT
    assert calls == 1 and result.stdout.count("Plan digest") == 1
    assert "stale" in result.stderr and "Traceback" not in result.stderr
    assert "Scan " not in result.stdout
    _no_execution(postgres_url)
