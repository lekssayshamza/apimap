"""Status-only comparisons, declaration limits, and the narrow module boundary."""

import asyncio
import json
from dataclasses import dataclass, field, replace
from uuid import UUID, uuid4

import pytest
from conftest import DeclarationOnlyModule
from pydantic import ValidationError

from apimap.assessment.authentication_access import AuthenticationAccessComparisonModule
from apimap.domain.assessment.authentication_details import AuthenticationDetail as Detail
from apimap.domain.assessment.authentication_rules import compare_access
from apimap.domain.assessment.execution import (
    BudgetExhausted,
    ExecutionCancelled,
    ExecutionDenied,
    HTTPExecutionError,
    LeaseLost,
)
from apimap.domain.assessment.modules import (
    BUILTIN_REGISTRY,
    ApprovedEndpoint,
    Capability,
    Mode,
    ModuleDeclaration,
    ModuleRegistry,
    ResponseMetadata,
    Risk,
    Setting,
    TaskKind,
)
from apimap.domain.assessment.profiles import ExecutionLimits, ModuleSelection, ProfileSettings
from apimap.domain.assessment.scans import (
    CheckObservation,
    CheckResult,
    ExecutionContext,
    Outcome,
    ResultReason,
    ScanSnapshot,
    ScopeSnapshot,
)
from apimap.domain.catalog import TargetContext
from apimap.domain.endpoints import EndpointKey
from apimap.shared.exceptions import DatabaseError

MODULE_ID = "authentication-access-comparison"


@pytest.mark.parametrize(
    ("anonymous", "authenticated", "outcome", "detail"),
    [
        (401, 200, Outcome.PASSED, Detail.ACCESS_OBSERVED),
        (401, 299, Outcome.PASSED, Detail.ACCESS_OBSERVED),
        (403, 204, Outcome.PASSED, Detail.ACCESS_OBSERVED),
        (200, 200, Outcome.INCONCLUSIVE, Detail.BOTH_SUCCESSFUL),
        (204, 299, Outcome.INCONCLUSIVE, Detail.BOTH_SUCCESSFUL),
        (200, 401, Outcome.INCONCLUSIVE, Detail.AUTHENTICATED_DENIED),
        (200, 403, Outcome.INCONCLUSIVE, Detail.AUTHENTICATED_DENIED),
        (401, 401, Outcome.INCONCLUSIVE, Detail.BOTH_DENIED),
        (401, 403, Outcome.INCONCLUSIVE, Detail.BOTH_DENIED),
        (403, 401, Outcome.INCONCLUSIVE, Detail.BOTH_DENIED),
        (403, 403, Outcome.INCONCLUSIVE, Detail.BOTH_DENIED),
        (404, 200, Outcome.INCONCLUSIVE, Detail.STATUS_CONTEXT),
        (401, 404, Outcome.INCONCLUSIVE, Detail.STATUS_CONTEXT),
        (302, 200, Outcome.INCONCLUSIVE, Detail.STATUS_CONTEXT),
        (200, 304, Outcome.INCONCLUSIVE, Detail.STATUS_CONTEXT),
        (401, 500, Outcome.INCONCLUSIVE, Detail.STATUS_CONTEXT),
        (500, 200, Outcome.INCONCLUSIVE, Detail.STATUS_CONTEXT),
        (503, 502, Outcome.INCONCLUSIVE, Detail.STATUS_CONTEXT),
        (407, 200, Outcome.INCONCLUSIVE, Detail.STATUS_CONTEXT),
    ],
)
def test_status_matrix(
    anonymous: int, authenticated: int, outcome: Outcome, detail: Detail
) -> None:
    actual, result = compare_access(anonymous, authenticated)
    assert actual == outcome and result.detail == detail
    assert actual != Outcome.FINDING
    assert result.reason == (
        ResultReason.EXPECTATION_MET if actual == Outcome.PASSED else ResultReason.INSUFFICIENT_DATA
    )
    assert result.http_status == anonymous and result.authenticated_http_status == authenticated
    assert result.severity is None and result.confidence is None and result.remediation is None
    assert result.advertised_methods == ()
    encoded = result.model_dump_json()
    assert len(encoded.encode()) <= 1024
    assert CheckResult.model_validate_json(encoded) == result


@pytest.mark.parametrize(
    ("anonymous_redirected", "authenticated_redirected"),
    [(True, False), (False, True), (True, True)],
)
@pytest.mark.parametrize(
    ("anonymous", "authenticated"), [(401, 200), (403, 204), (200, 200), (500, 404)]
)
def test_redirected_statuses_never_establish_access(
    anonymous_redirected: bool,
    authenticated_redirected: bool,
    anonymous: int,
    authenticated: int,
) -> None:
    outcome, result = compare_access(
        anonymous,
        authenticated,
        anonymous_redirected=anonymous_redirected,
        authenticated_redirected=authenticated_redirected,
    )
    assert outcome == Outcome.INCONCLUSIVE and result.detail == Detail.REDIRECTED
    assert result.http_status == anonymous and result.authenticated_http_status == authenticated
    assert result.reason == ResultReason.INSUFFICIENT_DATA
    assert result.severity is None and result.confidence is None


@pytest.mark.parametrize("invalid", [True, "200", 200.0, 99, 600, -1, {}, []])
def test_authenticated_status_requires_a_strict_http_status(invalid: object) -> None:
    with pytest.raises(ValidationError):
        CheckResult.model_validate(
            {"reason": ResultReason.INSUFFICIENT_DATA, "authenticated_http_status": invalid}
        )


def test_absent_authenticated_status_preserves_historical_serialization() -> None:
    result = CheckResult(reason=ResultReason.EXPECTATION_MET, http_status=200)
    assert "authenticated_http_status" not in result.model_dump(mode="json")
    assert CheckResult.model_validate_json(result.model_dump_json()) == result
    with pytest.raises(ValidationError):
        CheckResult.model_validate({"reason": ResultReason.INSUFFICIENT_DATA, "detail": "secret"})


@pytest.mark.parametrize("limit", [0, -1, 17, True, "1", 1.0])
def test_invalid_authentication_selection_limits(limit: object) -> None:
    declaration = AuthenticationAccessComparisonModule().declaration.model_dump()
    declaration["max_authentication_profiles"] = limit
    with pytest.raises(ValidationError):
        ModuleDeclaration.model_validate(declaration)


def test_authentication_limit_requires_the_declared_capability() -> None:
    declaration = AuthenticationAccessComparisonModule().declaration.model_dump()
    declaration["capabilities"] = (Capability.APPROVED_ENDPOINTS, Capability.SAFE_HTTP)
    with pytest.raises(ValidationError, match="requires selected authentication"):
        ModuleDeclaration.model_validate(declaration)


def settings() -> ProfileSettings:
    return ProfileSettings(
        mode=Mode.ACTIVE,
        max_risk=Risk.LOW,
        modules=(ModuleSelection(module_id=MODULE_ID),),
        limits=ExecutionLimits(request_budget=4, task_request_budget=4, max_concurrency=1),
    )


def test_registry_declaration_and_pinned_selection() -> None:
    declaration = BUILTIN_REGISTRY.get(MODULE_ID)
    assert declaration.version == "1.0.0"
    assert declaration.modes == (Mode.ACTIVE,) and declaration.risk == Risk.LOW
    assert declaration.task_kinds == (TaskKind.ENDPOINT,)
    assert set(declaration.capabilities) == set(Capability)
    assert declaration.checks == (MODULE_ID,) and declaration.max_authentication_profiles == 1
    selected = uuid4()
    snapshot = ScanSnapshot.capture(
        "Compare", None, settings(), BUILTIN_REGISTRY, (uuid4(),), (selected,)
    )
    assert snapshot.authentication_ids == (selected,)
    assert snapshot.modules[0].max_authentication_profiles == 1
    assert declaration.requires_authentication is True
    assert snapshot.modules[0].requires_authentication is True
    assert ScanSnapshot.model_validate_json(snapshot.model_dump_json()) == snapshot
    for invalid in ((), (selected, uuid4())):
        with pytest.raises(ValueError, match="exactly one selected authentication"):
            ScanSnapshot.capture("Compare", None, settings(), BUILTIN_REGISTRY, (uuid4(),), invalid)
        with pytest.raises(ValidationError, match="exactly one"):
            ScanSnapshot.model_validate(snapshot.model_dump() | {"authentication_ids": invalid})


def test_existing_modules_keep_their_authentication_selection_behavior(
    assessment_module: DeclarationOnlyModule,
) -> None:
    declaration = assessment_module.declaration
    assert declaration.requires_authentication is False
    declaration.validate_authentication_selection(())
    selected = tuple(uuid4() for _ in range(16))
    declaration.validate_authentication_selection(selected)
    capable = declaration.model_copy(
        update={"capabilities": (Capability.SAFE_HTTP, Capability.SELECTED_AUTHENTICATION)}
    )
    registry = ModuleRegistry((replace(assessment_module, declaration=capable),))
    registry.get(capable.module_id).validate_authentication_selection(selected)
    with pytest.raises(ValueError, match="requires an authentication profile"):
        registry.get(capable.module_id).validate_authentication_selection(())


def test_optional_limit_bounds_and_legacy_snapshot_compatibility() -> None:
    module = AuthenticationAccessComparisonModule()
    module.declaration = module.declaration.model_copy(update={"max_authentication_profiles": 2})
    registry = ModuleRegistry((module,))
    selected = (uuid4(), uuid4())
    snapshot = ScanSnapshot.capture("Two", None, settings(), registry, (uuid4(),), selected)
    assert snapshot.modules[0].max_authentication_profiles == 2
    for invalid in ((), (*selected, uuid4())):
        with pytest.raises(ValueError, match="between 1 and 2"):
            module.declaration.validate_authentication_selection(invalid)
        with pytest.raises(ValidationError, match="between 1 and 2"):
            ScanSnapshot.model_validate(snapshot.model_dump() | {"authentication_ids": invalid})
    legacy_settings = settings().model_copy(
        update={"modules": (ModuleSelection(module_id="http-methods-security-headers"),)}
    )
    original = ScanSnapshot.capture(
        "Legacy", None, legacy_settings, BUILTIN_REGISTRY, (uuid4(),), ()
    )
    legacy = original.model_dump(mode="json")
    for pinned in legacy["modules"]:
        assert "max_authentication_profiles" not in pinned
        assert pinned.pop("requires_authentication") is False
    restored = ScanSnapshot.model_validate_json(json.dumps(legacy))
    assert restored.modules[0].requires_authentication is None
    assert restored.model_dump(mode="json") == legacy


@pytest.mark.parametrize("required", [False, True])
def test_required_authentication_is_pinned_without_a_maximum(required: bool) -> None:
    module = AuthenticationAccessComparisonModule()
    capabilities: tuple[Capability, ...] = (Capability.APPROVED_ENDPOINTS, Capability.SAFE_HTTP)
    if required:
        capabilities += (Capability.SELECTED_AUTHENTICATION,)
    module.declaration = module.declaration.model_copy(
        update={"capabilities": capabilities, "max_authentication_profiles": None}
    )
    registry = ModuleRegistry((module,))
    references = (uuid4(),) if required else ()
    snapshot = ScanSnapshot.capture("Required", None, settings(), registry, (uuid4(),), references)
    assert snapshot.modules[0].requires_authentication is required
    assert snapshot.modules[0].max_authentication_profiles is None
    encoded = snapshot.model_dump(mode="json")
    assert encoded["modules"][0]["requires_authentication"] is required
    assert ScanSnapshot.model_validate_json(json.dumps(encoded)) == snapshot
    encoded["authentication_ids"] = []
    if required:
        with pytest.raises(ValidationError, match="at least one selected authentication"):
            ScanSnapshot.model_validate_json(json.dumps(encoded))
    else:
        assert not ScanSnapshot.model_validate_json(json.dumps(encoded)).authentication_ids
    # Only the capability may set the declaration property.
    with pytest.raises(ValidationError):
        ModuleDeclaration.model_validate(
            module.declaration.model_dump() | {"requires_authentication": not required}
        )


def test_pinned_limit_cannot_contradict_authentication_requirement() -> None:
    snapshot = ScanSnapshot.capture(
        "Required", None, settings(), BUILTIN_REGISTRY, (uuid4(),), (uuid4(),)
    )
    pinned = snapshot.modules[0].model_dump() | {"requires_authentication": False}
    with pytest.raises(ValidationError, match="limit requires authentication"):
        type(snapshot.modules[0]).model_validate(pinned)


@dataclass
class Client:
    cancellation: asyncio.Event
    calls: list[tuple[UUID, UUID | None]] = field(default_factory=list)
    failure_at: int = 0
    failure: Exception | None = None
    cancel_after: int = 0
    anonymous_redirected: bool = False
    authenticated_redirected: bool = False

    async def get(
        self, endpoint_id: UUID, *, authentication_id: UUID | None = None
    ) -> ResponseMetadata:
        self.calls.append((endpoint_id, authentication_id))
        if len(self.calls) == self.failure_at:
            assert self.failure is not None
            raise self.failure
        if len(self.calls) == self.cancel_after:
            self.cancellation.set()
        return ResponseMetadata(
            401 if authentication_id is None else 200,
            (("Set-Cookie", "private-cookie"), ("Authorization", "private-credential")),
            redirected=self.anonymous_redirected
            if authentication_id is None
            else self.authenticated_redirected,
        )

    async def options(
        self, endpoint_id: UUID, *, authentication_id: UUID | None = None
    ) -> ResponseMetadata:
        raise AssertionError("The comparison may only send GET requests.")


@dataclass
class Budget:
    remaining: int = 4


@dataclass
class Collector:
    observations: list[CheckObservation] = field(default_factory=list)

    def add(self, observation: CheckObservation) -> None:
        self.observations.append(observation)


def context() -> tuple[ExecutionContext, Client, Collector, asyncio.Event]:
    cancelled = asyncio.Event()
    client, collector = Client(cancelled), Collector()
    endpoint = ApprovedEndpoint(uuid4(), EndpointKey.normalize("GET", "/ready"))
    return (
        ExecutionContext(
            TargetContext(uuid4(), uuid4()),
            ScopeSnapshot(
                root="https://example.test/",
                include_subdomains=False,
                allow_private_networks=False,
                allow_loopback=False,
                rules=(),
            ),
            (endpoint,),
            endpoint,
            (),
            (uuid4(),),
            client,
            Budget(),
            cancelled,
            collector,
        ),
        client,
        collector,
        cancelled,
    )


@pytest.mark.parametrize(
    ("anonymous_redirected", "authenticated_redirected"),
    [(False, False), (True, False), (False, True), (True, True)],
)
def test_order_and_exact_selected_profile_with_safe_evidence(
    anonymous_redirected: bool,
    authenticated_redirected: bool,
) -> None:
    ctx, client, collector, _ = context()
    client.anonymous_redirected = anonymous_redirected
    client.authenticated_redirected = authenticated_redirected
    asyncio.run(AuthenticationAccessComparisonModule().execute(ctx))
    endpoint = ctx.approved_endpoints[0].id
    assert client.calls == [(endpoint, None), (endpoint, ctx.authentication_ids[0])]
    (observation,) = collector.observations
    redirected = anonymous_redirected or authenticated_redirected
    assert observation.check_key == MODULE_ID
    assert observation.status == (Outcome.INCONCLUSIVE if redirected else Outcome.PASSED)
    assert observation.result.detail == (
        Detail.REDIRECTED if redirected else Detail.ACCESS_OBSERVED
    )
    assert observation.result.http_status == 401
    assert observation.result.authenticated_http_status == 200
    encoded = observation.model_dump_json() + repr(observation)
    for secret in ("private-cookie", "private-credential", str(ctx.authentication_ids[0])):
        assert secret not in encoded
    assert len(observation.result.model_dump_json()) < 1024


@pytest.mark.parametrize("count", [0, 2])
def test_invalid_direct_execution_context_cannot_send_requests(count: int) -> None:
    ctx, client, collector, _ = context()
    with pytest.raises(ExecutionDenied, match="exactly one"):
        asyncio.run(
            AuthenticationAccessComparisonModule().execute(
                replace(ctx, authentication_ids=tuple(uuid4() for _ in range(count)))
            )
        )
    assert not client.calls and not collector.observations


@pytest.mark.parametrize("kind", ["unselected", "post", "template", "unapproved", "missing"])
def test_only_selected_approved_concrete_get_endpoints_are_requested(kind: str) -> None:
    ctx, client, collector, _ = context()
    task = ctx.approved_endpoints[0]
    if kind == "unselected":
        other = ApprovedEndpoint(uuid4(), EndpointKey.normalize("GET", "/other"))
        ctx = replace(
            ctx,
            approved_endpoints=(task, other),
            configuration=(Setting(key="endpoints", value=(other.id,)),),
        )
    elif kind in ("post", "template"):
        task = ApprovedEndpoint(
            task.id,
            EndpointKey.normalize(
                "POST" if kind == "post" else "GET", "/{id}" if kind == "template" else "/post"
            ),
        )
        ctx = replace(ctx, approved_endpoints=(task,), task_endpoint=task)
    else:
        ctx = replace(
            ctx, task_endpoint=None if kind == "missing" else ApprovedEndpoint(uuid4(), task.route)
        )
    asyncio.run(AuthenticationAccessComparisonModule().execute(ctx))
    assert client.calls == []
    assert collector.observations[0].status == Outcome.SKIPPED


def test_explicit_endpoint_selection_rejects_unknown_or_duplicate_ids() -> None:
    ctx, _, _, _ = context()
    for invalid in ((uuid4(),), (ctx.approved_endpoints[0].id,) * 2):
        with pytest.raises(ValueError):
            configuration = BUILTIN_REGISTRY.configuration(MODULE_ID, {"endpoints": invalid})
            BUILTIN_REGISTRY.selected_endpoints(MODULE_ID, configuration, ctx.approved_endpoints)


@pytest.mark.parametrize("failure_at", [1, 2])
@pytest.mark.parametrize("budget", [False, True])
def test_failed_exchanges_never_persist_a_partial_comparison(failure_at: int, budget: bool) -> None:
    ctx, client, collector, _ = context()
    client.failure_at = failure_at
    client.failure = (
        BudgetExhausted("private-error") if budget else HTTPExecutionError("private-error")
    )
    asyncio.run(AuthenticationAccessComparisonModule().execute(ctx))
    (observation,) = collector.observations
    assert len(client.calls) == failure_at
    assert observation.status == (Outcome.SKIPPED if budget else Outcome.ERROR)
    assert observation.result.reason == (
        ResultReason.BUDGET_EXHAUSTED if budget else ResultReason.TRANSPORT_ERROR
    )
    assert observation.result.http_status is None
    assert observation.result.authenticated_http_status is None
    assert "private-error" not in observation.model_dump_json() + repr(observation)


@pytest.mark.parametrize("cancel_after", [0, 1, 2])
def test_cancellation_does_not_emit_a_comparison(cancel_after: int) -> None:
    ctx, client, collector, cancelled = context()
    client.cancel_after = cancel_after
    if cancel_after == 0:
        cancelled.set()
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(AuthenticationAccessComparisonModule().execute(ctx))
    assert len(client.calls) == cancel_after and not collector.observations


@pytest.mark.parametrize("failure", [ExecutionDenied, ExecutionCancelled, LeaseLost, DatabaseError])
def test_execution_control_failures_propagate(failure: type[Exception]) -> None:
    ctx, client, collector, _ = context()
    client.failure_at, client.failure = 2, failure("safe-failure")
    with pytest.raises(failure):
        asyncio.run(AuthenticationAccessComparisonModule().execute(ctx))
    assert not collector.observations


def test_completed_comparison_is_not_repeated() -> None:
    ctx, client, collector, _ = context()
    asyncio.run(
        AuthenticationAccessComparisonModule().execute(
            replace(ctx, completed_check_keys=(MODULE_ID,))
        )
    )
    assert not client.calls and not collector.observations
