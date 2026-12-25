"""Foreground scan execution and persisted progress."""

import json
import sys
from asyncio import run
from collections.abc import Callable, Coroutine
from typing import Annotated, Literal
from uuid import UUID

import typer
from rich.text import Text

from apimap.application.assessment import Assessment, StalePlan
from apimap.application.assessment_execution import AssessmentExecutor
from apimap.cli.commands.catalog_common import message, show_table, workspace_command
from apimap.cli.output import OutputOptions
from apimap.domain.assessment.modules import Capability, Mode
from apimap.domain.assessment.profiles import builtin_profile
from apimap.domain.assessment.scans import ResolvedPlan, Scan
from apimap.domain.endpoints import EndpointKey
from apimap.shared.exceptions import ExitCode, InputError

TargetOption = Annotated[UUID, typer.Option(help="Target UUID.")]
BuiltinOption = Annotated[str | None, typer.Option(help="Built-in preset.")]
ProfileOption = Annotated[UUID | None, typer.Option(help="Custom profile UUID.")]
EndpointsOption = Annotated[list[UUID] | None, typer.Option(help="Approved endpoint UUID.")]
AuthenticationOption = Annotated[
    list[UUID] | None, typer.Option(help="Selected auth profile UUID.")
]
_MAX_PLAN_REVIEWS = 3


def _show_plan(plan: ResolvedPlan, digest: str, options: OutputOptions) -> None:
    config = plan.configuration
    refs, ceilings = config.references, config.ceilings
    assert refs is not None and ceilings is not None
    scope = plan.scope
    console = options.console()
    show_table(
        options,
        "Assessment plan (V2)",
        ("Setting", "Value"),
        [
            ("Project UUID", str(plan.project_id)),
            ("Target UUID", str(plan.target_id)),
            ("Target state", refs.target_status.value),
            ("Profile", Text(config.profile_name)),
            (
                "Profile source",
                str(config.custom_profile_id) if config.custom_profile_id else "Built-in",
            ),
            ("Profile revision", str(refs.source.model_dump(mode="json")["revision"] or "—")),
            ("Mode", config.settings.mode.value),
            ("Maximum risk", config.settings.max_risk.name.lower()),
            ("Scope root", Text(scope.root)),
            ("Include subdomains", str(scope.include_subdomains)),
            ("Allow private networks", str(scope.allow_private_networks)),
            ("Allow loopback", str(scope.allow_loopback)),
        ],
        always=True,
    )
    show_table(
        options,
        "Effective scope rules",
        ("Effect", "Category", "Pattern"),
        [(rule.effect.value, rule.category.value, Text(rule.pattern)) for rule in scope.rules]
        or [("—", "—", "No enabled rules")],
        always=True,
    )
    routes = {pin.id: EndpointKey(pin.method, pin.path) for pin in refs.endpoints}
    show_table(
        options,
        "Selected approved endpoints",
        ("UUID", "Method", "Path", "Assessment HTTP"),
        [
            (
                str(id_),
                route.method.value,
                Text(route.path),
                "Concrete GET" if route.is_concrete_get else "Ineligible",
            )
            for id_, route in routes.items()
        ]
        or [("—", "—", "No endpoints selected", "—")],
        always=True,
    )
    if any(not route.is_concrete_get for route in routes.values()):
        console.print("Assessment HTTP requires a concrete GET route.", soft_wrap=True)
    show_table(
        options,
        "Selected authentication profiles",
        ("UUID", "Method", "Revision (UTC)"),
        [
            (str(pin.id), pin.method.value, pin.model_dump(mode="json")["revision"])
            for pin in refs.authentication
        ]
        or [("—", "None selected", "—")],
        always=True,
    )

    subjects_by_module = plan.task_subjects()
    for module, selection, subjects in zip(
        config.modules, config.settings.modules, subjects_by_module, strict=True
    ):
        contract = module.execution_contract()
        work = f"{subjects.count(None)} target / {len(subjects) - subjects.count(None)} endpoint"
        if Capability.SAFE_HTTP in contract.capabilities:
            eligible_http = sum(routes[id_].is_concrete_get for id_ in subjects if id_ is not None)
            work += f" ({eligible_http} concrete GET endpoint tasks)"
        console.print(f"Module {module.module_id}@{module.version}", soft_wrap=True)
        show_table(
            options,
            "Module execution",
            ("Setting", "Value"),
            [
                ("Risk", contract.risk.name.lower()),
                ("Capabilities", ", ".join(contract.capabilities) or "None"),
                (
                    "Resolved options",
                    "\n".join(
                        f"{setting.key} = {json.dumps(setting.model_dump(mode='json')['value'])}"
                        for setting in selection.configuration
                    )
                    or "No options",
                ),
                ("Planned tasks", work if subjects else "No eligible task subjects"),
            ],
            always=True,
        )
    if not config.modules:
        console.print("No assessment modules selected.", soft_wrap=True)
    if not any(subjects_by_module):
        console.print("This plan contains no eligible work.", soft_wrap=True)

    requested = config.settings.limits
    show_table(
        options,
        "Execution limits",
        ("Limit", "Requested", "Effective ceiling"),
        [
            (
                "HTTP hop budget per scan",
                str(requested.request_budget),
                str(ceilings.request_budget),
            ),
            (
                "HTTP hop budget per task",
                str(requested.task_request_budget),
                str(ceilings.task_request_budget),
            ),
            ("Concurrent workers", str(requested.max_concurrency), str(ceilings.max_concurrency)),
            ("HTTP hops per exchange", "—", str(ceilings.http.max_hops)),
            ("Redirects per exchange", "—", str(ceilings.http.max_redirects)),
            ("Connect timeout (ms)", "—", str(ceilings.http.connect_timeout_ms)),
            ("Exchange timeout (ms)", "—", str(ceilings.http.exchange_timeout_ms)),
            ("Minimum hop interval (ms)", "—", str(ceilings.http.min_host_interval_ms)),
            ("Response bytes", "—", str(ceilings.http.max_response_bytes)),
            ("Header bytes per field", "—", str(ceilings.http.max_header_bytes)),
            ("Response headers", "—", str(ceilings.http.max_headers)),
            ("Authorization lifetime (seconds)", "—", str(ceilings.authorization_seconds)),
        ],
        always=True,
    )
    console.print(f"Plan digest (SHA-256): {digest}", soft_wrap=True)


def _can_review_interactively() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()


def _accept_with_review(
    service: Assessment,
    options: OutputOptions,
    resolve: Callable[[], Coroutine[object, object, ResolvedPlan]],
) -> Scan:
    for attempt in range(_MAX_PLAN_REVIEWS):
        plan = run(resolve())
        digest = plan.digest()
        _show_plan(plan, digest, options)
        challenge = f"accept {digest[:12]}" if attempt else None
        if challenge is None:
            prompt = "Authorize execution of this exact plan? [y/N]: "
        else:
            prompt = (
                f"Type '{challenge}' to authorize the replacement plan, or press Enter to cancel: "
            )
        # Reading outside the asyncio runner lets Ctrl-C interrupt blocking terminal input.
        typer.echo(prompt, nl=False)
        try:
            answer = sys.stdin.readline()
        except (EOFError, KeyboardInterrupt):
            answer = ""
        authorized = (
            answer.strip().lower() in {"y", "yes"}
            if challenge is None
            else answer == f"{challenge}\n"
        )
        if not authorized:
            typer.echo("Assessment plan was not authorized.", err=True)
            raise typer.Exit(ExitCode.CANCELLED)

        async def confirmation(_: ResolvedPlan, confirmed_digest: str = digest) -> str:
            return confirmed_digest

        try:
            return run(service.confirm_plan_interactively(plan, confirmation))
        except StalePlan:
            if attempt == _MAX_PLAN_REVIEWS - 1:
                raise InputError(
                    "The assessment plan kept changing. Preview it again and rerun scan start."
                ) from None
            typer.echo(
                "The reviewed assessment plan is stale. The previous confirmation does not "
                "carry over. Review the replacement plan.",
                err=True,
            )
    raise AssertionError("Plan review must accept, stop, or exhaust its retry limit.")


def create_scan_cli() -> typer.Typer:
    app = typer.Typer(no_args_is_help=True, rich_markup_mode=None)

    @app.command()
    def plan(
        context: typer.Context,
        target: TargetOption,
        builtin: BuiltinOption = None,
        profile: ProfileOption = None,
        endpoint: EndpointsOption = None,
        authentication: AuthenticationOption = None,
        format: Annotated[Literal["table", "json"], typer.Option()] = "table",
    ) -> None:
        """Preview a resolved V2 assessment plan without creating a scan."""
        with workspace_command(context, Assessment) as (service, options):
            resolved = run(
                service.resolve_plan(
                    target,
                    builtin=builtin,
                    profile_id=profile,
                    endpoint_ids=tuple(endpoint or ()),
                    authentication_ids=tuple(authentication or ()),
                )
            )
            digest = resolved.digest()
            if format == "json":
                typer.echo(
                    json.dumps(
                        {
                            "schema_version": 1,
                            "plan_digest": digest,
                            "plan": resolved.model_dump(mode="json"),
                        },
                        sort_keys=True,
                    )
                )
            else:
                _show_plan(resolved, digest, options)

    @app.command()
    def start(
        context: typer.Context,
        target: TargetOption,
        builtin: BuiltinOption = None,
        profile: ProfileOption = None,
        endpoint: EndpointsOption = None,
        authentication: AuthenticationOption = None,
        confirm_authorized: Annotated[
            bool, typer.Option(help="Explicitly authorize execution without a prompt.")
        ] = False,
        plan_digest: Annotated[
            str | None, typer.Option(help="Require this preview digest with --confirm-authorized.")
        ] = None,
        legacy_v1: Annotated[
            bool, typer.Option(help="Use legacy V1 scan creation with --confirm-authorized.")
        ] = False,
    ) -> None:
        """Review and authorize a V2 plan, then execute it in the foreground."""
        with workspace_command(context, AssessmentExecutor) as (service, options):
            if (builtin is None) == (profile is None):
                raise InputError("Select exactly one --builtin or --profile.")
            if plan_digest is not None and (not confirm_authorized or legacy_v1):
                raise InputError("--plan-digest requires V2 execution with --confirm-authorized.")
            if not confirm_authorized and (legacy_v1 or not _can_review_interactively()):
                raise InputError(
                    "Execution requires --confirm-authorized outside V2 terminal review."
                )

            endpoints = tuple(endpoint or ())
            auth = tuple(authentication or ())

            async def resolve() -> ResolvedPlan:
                return await service.resolve_plan(
                    target,
                    builtin=builtin,
                    profile_id=profile,
                    endpoint_ids=endpoints,
                    authentication_ids=auth,
                )

            if legacy_v1:

                async def create_legacy() -> Scan:
                    definition = (
                        await service.profile(profile)
                        if profile
                        else builtin_profile(builtin or "")
                    )
                    message(options, "Creating a legacy V1 scan.")
                    return await service.create_scan(
                        target,
                        builtin=builtin,
                        profile_id=profile,
                        endpoint_ids=endpoints,
                        authentication_ids=auth,
                        acknowledge_active=definition.settings.mode == Mode.ACTIVE,
                    )

                scan = run(create_legacy())
            elif confirm_authorized:
                reviewed = run(resolve())
                digest = reviewed.digest()
                _show_plan(reviewed, digest, options)
                scan = run(
                    service.create_scan_from_plan(
                        reviewed,
                        confirmed_digest=digest if plan_digest is None else plan_digest,
                        acknowledge_active=reviewed.configuration.settings.mode == Mode.ACTIVE,
                        explicit_flag=True,
                    )
                )
            else:
                scan = _accept_with_review(service, options, resolve)

            message(options, f"Scan {scan.id}")
            message(
                options, f"apimap --project {scan.owner.project_id} scan status {target} {scan.id}"
            )
            with options.console().status("Executing assessment"):
                result = run(service.execute(target, scan.id))
            message(options, f"Scan {result.status}.")

    @app.command()
    def status(context: typer.Context, target: UUID, scan: UUID) -> None:
        """Show persisted scan status and task progress."""
        with workspace_command(context, AssessmentExecutor) as (service, options):
            result = run(service.scan(target, scan))
            tasks = run(service.tasks(target, scan))
            message(options, f"Scan {result.id} {result.status}")
            show_table(
                options,
                "Assessment tasks",
                ("Task", "Status", "Attempts"),
                [(task.key, task.status.value, str(task.attempt_count)) for task in tasks],
            )

    @app.command()
    def cancel(context: typer.Context, target: UUID, scan: UUID) -> None:
        """Record a cancellation request for the executor."""
        with workspace_command(context, AssessmentExecutor) as (service, options):
            run(service.cancel(target, scan))
            message(options, "Cancellation requested.")

    @app.command()
    def revoke(context: typer.Context, target: UUID, scan: UUID) -> None:
        """Revoke a scan's execution authorization."""
        with workspace_command(context, AssessmentExecutor) as (service, options):
            run(service.cancel(target, scan, revoke=True))
            message(options, "Authorization revoked.")

    @app.command()
    def resume(
        context: typer.Context,
        target: UUID,
        scan: UUID,
        confirm_authorized: Annotated[
            bool, typer.Option(help="Acknowledge resumed execution.")
        ] = False,
    ) -> None:
        """Resume an interrupted or abandoned scan after policy validation."""
        with workspace_command(context, AssessmentExecutor) as (service, options):
            if not confirm_authorized:
                raise InputError("Resume requires --confirm-authorized.")
            with options.console().status("Resuming assessment"):
                result = run(service.execute(target, scan, resume=True))
            message(options, f"Scan {result.id} {result.status}.")

    return app
