"""HTTP response interpretation and module contract without network activity."""

import asyncio
from dataclasses import dataclass, field
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError

from apimap.assessment.http_security import HTTPSecurityModule
from apimap.domain.assessment.execution import BudgetExhausted, HTTPExecutionError
from apimap.domain.assessment.header_details import HeaderDetail as Detail
from apimap.domain.assessment.header_rules import assess_headers, assess_methods
from apimap.domain.assessment.modules import (
    BUILTIN_REGISTRY,
    ApprovedEndpoint,
    ResponseMetadata,
    Setting,
)
from apimap.domain.assessment.scans import (
    CheckObservation,
    CheckResult,
    ExecutionContext,
    Outcome,
    ScopeSnapshot,
)
from apimap.domain.catalog import TargetContext
from apimap.domain.endpoints import EndpointKey


@pytest.mark.parametrize(
    ("allow", "detail", "outcome"),
    [
        (None, Detail.ALLOW_MISSING, Outcome.INCONCLUSIVE),
        ("", Detail.ALLOW_EMPTY, Outcome.INCONCLUSIVE),
        ("GET,,POST", Detail.ALLOW_INVALID, Outcome.INCONCLUSIVE),
        ("GET, GET", Detail.ALLOW_INVALID, Outcome.INCONCLUSIVE),
        ("GET /secret", Detail.ALLOW_INVALID, Outcome.INCONCLUSIVE),
        ("get, head, OPTIONS", Detail.METHODS_ADVERTISED, Outcome.PASSED),
        ("GET, X-CUSTOM", Detail.ALLOW_UNSUPPORTED, Outcome.INCONCLUSIVE),
        ("GET, TRACE", Detail.RISKY_ADVERTISED, Outcome.INCONCLUSIVE),
        ("CONNECT", Detail.RISKY_ADVERTISED, Outcome.INCONCLUSIVE),
        ("PUT", Detail.RISKY_ADVERTISED, Outcome.INCONCLUSIVE),
        ("DELETE", Detail.RISKY_ADVERTISED, Outcome.INCONCLUSIVE),
        ("x" * 5000, Detail.ALLOW_INVALID, Outcome.INCONCLUSIVE),
    ],
)
def test_allow(allow: str | None, detail: Detail, outcome: Outcome) -> None:
    headers = () if allow is None else (("Allow", allow),)
    status, result = assess_methods(ResponseMetadata(200, headers))
    assert status == outcome and result.detail == detail
    assert result.severity is None and result.confidence is None
    assert len(result.model_dump_json()) < 1024


@pytest.mark.parametrize("status", [405, 501, 401, 500])
def test_options_status_context(status: int) -> None:
    outcome, result = assess_methods(ResponseMetadata(status, (("Allow", "TRACE"),)))
    assert outcome == Outcome.INCONCLUSIVE and result.http_status == status
    assert result.detail == (
        Detail.OPTIONS_UNSUPPORTED if status in (405, 501) else Detail.RESPONSE_CONTEXT
    )


@pytest.mark.parametrize(
    ("key", "value", "detail", "outcome"),
    [
        ("strict-transport-security", "max-age=100", Detail.RECOGNIZED, Outcome.PASSED),
        (
            "strict-transport-security",
            'max-age="100"; includeSubDomains;',
            Detail.INVALID,
            Outcome.FINDING,
        ),
        ("strict-transport-security", "max-age=0", Detail.HSTS_DISABLED, Outcome.FINDING),
        ("strict-transport-security", "max-age=100; max-age=10", Detail.INVALID, Outcome.FINDING),
        ("strict-transport-security", "max-age=bad", Detail.INVALID, Outcome.FINDING),
        ("strict-transport-security", "includeSubDomains", Detail.INVALID, Outcome.FINDING),
        (
            "content-security-policy",
            "default-src 'self'; object-src 'none'",
            Detail.RECOGNIZED,
            Outcome.PASSED,
        ),
        ("content-security-policy", "default-src 'none'", Detail.RECOGNIZED, Outcome.PASSED),
        ("content-security-policy", "script-src", Detail.RECOGNIZED, Outcome.PASSED),
        ("content-security-policy", "script-src 'unsafe-inline'", Detail.CSP_WEAK, Outcome.FINDING),
        ("content-security-policy", "default-src *", Detail.CSP_WEAK, Outcome.FINDING),
        ("content-security-policy", "script-src 'unsafe-eval'", Detail.CSP_WEAK, Outcome.FINDING),
        (
            "content-security-policy",
            "frame-ancestors 'none'",
            Detail.CSP_PARTIAL,
            Outcome.INCONCLUSIVE,
        ),
        (
            "content-security-policy",
            "script-src 'nonce-Zml4dHVyZQ==' 'strict-dynamic'",
            Detail.CSP_PARTIAL,
            Outcome.INCONCLUSIVE,
        ),
        ("content-security-policy", "script-src 'self", Detail.INVALID, Outcome.FINDING),
        ("x-content-type-options", "nosniff", Detail.RECOGNIZED, Outcome.PASSED),
        ("x-content-type-options", "NoSniff", Detail.RECOGNIZED, Outcome.PASSED),
        ("x-content-type-options", "sniff", Detail.INVALID, Outcome.FINDING),
        ("referrer-policy", "unknown, no-referrer", Detail.RECOGNIZED, Outcome.PASSED),
        ("referrer-policy", "origin", Detail.RECOGNIZED, Outcome.PASSED),
        ("referrer-policy", "unsafe-url", Detail.REFERRER_UNSAFE, Outcome.FINDING),
        ("referrer-policy", "misspelled", Detail.INVALID, Outcome.FINDING),
        (
            "permissions-policy",
            "camera=(), microphone=(self)",
            Detail.PERMISSIONS_CONTEXT,
            Outcome.INCONCLUSIVE,
        ),
        (
            "permissions-policy",
            'geolocation=(self "https://example.test")',
            Detail.PERMISSIONS_CONTEXT,
            Outcome.INCONCLUSIVE,
        ),
        ("permissions-policy", "camera=*", Detail.PERMISSIONS_CONTEXT, Outcome.INCONCLUSIVE),
        ("permissions-policy", "camera 'none'", Detail.INVALID, Outcome.FINDING),
    ],
)
def test_header_rules(key: str, value: str, detail: Detail, outcome: Outcome) -> None:
    status, result = assess_headers(ResponseMetadata(200, ((key, value),), "text/html", True))[key]
    assert status == outcome and result.detail == detail
    if status == Outcome.FINDING:
        assert result.severity is not None and result.severity.value == "low"
        assert result.confidence is not None and result.confidence.value == "medium"
        assert result.remediation is not None
    else:
        assert result.severity is None and result.confidence is None


def test_missing_headers_are_context_aware_and_safe() -> None:
    json_results = assess_headers(ResponseMetadata(200, content_type="application/json"))
    assert json_results["strict-transport-security"][0] == Outcome.SKIPPED
    assert json_results["content-security-policy"][0] == Outcome.SKIPPED
    ip = assess_headers(
        ResponseMetadata(200, content_type="text/html", https=True, hsts_host=False)
    )
    assert ip["strict-transport-security"][0] == Outcome.SKIPPED
    html = assess_headers(ResponseMetadata(200, content_type="text/html", https=True))
    assert html["strict-transport-security"][1].detail == Detail.MISSING
    assert html["content-security-policy"][0] == Outcome.FINDING
    assert html["referrer-policy"][1].detail == Detail.BROWSER_DEFAULT
    assert html["permissions-policy"][0] == Outcome.INCONCLUSIVE
    assert all(
        value[0] != Outcome.FINDING
        for value in assess_headers(
            ResponseMetadata(401, content_type="text/html", https=True)
        ).values()
    )
    response = ResponseMetadata(
        200,
        (
            ("Content-Security-Policy", "report-uri https://user:secret@example.test"),
            ("Set-Cookie", "secret-cookie"),
        ),
        "text/html",
        True,
    )
    encoded = str(assess_headers(response)) + repr(response)
    assert "user:secret" not in encoded and "secret-cookie" not in encoded
    duplicate = ResponseMetadata(
        200,
        (
            ("Content-Security-Policy", "default-src 'self'"),
            ("Content-Security-Policy", "script-src 'none'"),
        ),
        "text/html",
        True,
    )
    assert assess_headers(duplicate)["content-security-policy"][0] == Outcome.INCONCLUSIVE
    with pytest.raises(ValidationError):
        CheckResult.model_validate({"reason": "expectation-met", "detail": "secret"})


@dataclass
class Client:
    calls: list[tuple[str, UUID]] = field(default_factory=list)
    failure: Exception | None = None

    async def get(
        self, endpoint_id: UUID, *, authentication_id: UUID | None = None
    ) -> ResponseMetadata:
        assert authentication_id is None
        self.calls.append(("GET", endpoint_id))
        if self.failure:
            raise self.failure
        return ResponseMetadata(200, content_type="application/json")

    async def options(
        self, endpoint_id: UUID, *, authentication_id: UUID | None = None
    ) -> ResponseMetadata:
        self.calls.append(("OPTIONS", endpoint_id))
        if self.failure:
            raise self.failure
        return ResponseMetadata(405)


@dataclass
class Budget:
    remaining: int = 25


@dataclass
class Collector:
    observations: list[CheckObservation] = field(default_factory=list)

    def add(self, observation: CheckObservation) -> None:
        self.observations.append(observation)


def context(
    endpoints: tuple[ApprovedEndpoint, ...],
    task: ApprovedEndpoint,
    settings: tuple[Setting, ...] = (),
    completed: tuple[str, ...] = (),
    failure: Exception | None = None,
) -> tuple[ExecutionContext, Client, Collector]:
    client, collector = Client(failure=failure), Collector()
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
            endpoints,
            task,
            settings,
            (),
            client,
            Budget(),
            asyncio.Event(),
            collector,
            completed,
        ),
        client,
        collector,
    )


def test_default_and_explicit_endpoint_selection() -> None:
    first, second = (
        ApprovedEndpoint(uuid4(), EndpointKey.normalize("GET", path)) for path in ("/a", "/b")
    )
    post = ApprovedEndpoint(uuid4(), EndpointKey.normalize("POST", "/post"))
    registry = BUILTIN_REGISTRY
    module = HTTPSecurityModule()
    assert registry.get(module.declaration.module_id).version == "1.0.0"
    assert registry.selected_endpoints(module.declaration.module_id, (), (first, second, post)) == (
        first.id,
        second.id,
    )
    selected = registry.configuration(module.declaration.module_id, {"endpoints": (second.id,)})
    for endpoint in (first, second):
        ctx, client, collector = context((first, second), endpoint, selected)
        asyncio.run(module.execute(ctx))
        assert len(collector.observations) == 6
        assert client.calls == (
            [("OPTIONS", second.id), ("GET", second.id)] if endpoint == second else []
        )
    for invalid in (
        (uuid4(),),
        (post.id,),
        (first.id, first.id),
        ("bad",),
        tuple(uuid4() for _ in range(129)),
    ):
        with pytest.raises(ValueError):
            configuration = registry.configuration(
                module.declaration.module_id, {"endpoints": invalid}
            )
            registry.selected_endpoints(
                module.declaration.module_id, configuration, (first, second, post)
            )


@pytest.mark.parametrize("failure", [HTTPExecutionError("Failure"), BudgetExhausted("Budget")])
def test_failure_and_resume_are_deterministic(failure: Exception) -> None:
    endpoint = ApprovedEndpoint(uuid4(), EndpointKey.normalize("GET", "/a"))
    module = HTTPSecurityModule()
    ctx, client, collector = context(
        (endpoint,), endpoint, completed=("http-methods",), failure=failure
    )
    asyncio.run(module.execute(ctx))
    assert client.calls == [("GET", endpoint.id)]
    assert tuple(item.check_key for item in collector.observations) == module.declaration.checks[1:]
    expected = Outcome.SKIPPED if isinstance(failure, BudgetExhausted) else Outcome.ERROR
    assert all(item.status == expected for item in collector.observations)
    ctx, client, collector = context((endpoint,), endpoint, completed=module.declaration.checks)
    asyncio.run(module.execute(ctx))
    assert not client.calls and not collector.observations


def test_large_positive_hsts_age_is_not_a_template_violation() -> None:
    outcome, result = assess_headers(
        ResponseMetadata(
            200,
            (("Strict-Transport-Security", "max-age=" + "9" * 100),),
            "text/html",
            True,
        )
    )["strict-transport-security"]
    assert outcome == Outcome.PASSED and result.detail == Detail.RECOGNIZED


@pytest.mark.parametrize(
    ("allow", "known"),
    [
        ("GET, X-CUSTOM", ("GET",)),
        ("GET, OPTIONS, PROPFIND", ("GET", "OPTIONS")),
        ("PROPFIND", ()),
        ("GET, TRACE, PROPFIND", ("GET", "TRACE")),
        ("get, propfind", ("GET",)),
        ("GET, X-private-token", ("GET",)),
    ],
)
def test_unknown_methods_are_inconclusive_without_raw_evidence(
    allow: str,
    known: tuple[str, ...],
) -> None:
    outcome, result = assess_methods(ResponseMetadata(200, (("Allow", allow),)))
    assert outcome == Outcome.INCONCLUSIVE and result.detail == Detail.ALLOW_UNSUPPORTED
    assert tuple(method.value for method in result.advertised_methods) == known
    assert result.severity is None and result.confidence is None and result.remediation is None
    encoded = result.model_dump_json()
    assert all(token not in encoded for token in ("X-CUSTOM", "PROPFIND", "X-private-token"))
    assert len(encoded.encode()) < 1024


@pytest.mark.parametrize(
    ("value", "detail"),
    [
        ("max-age=0", Detail.HSTS_DISABLED),
        ("max-age=0000", Detail.HSTS_DISABLED),
        ("max-age=1", Detail.RECOGNIZED),
        ("max-age=0001", Detail.RECOGNIZED),
        ("max-age=100; includeSubDomains;", Detail.RECOGNIZED),
        ("MAX-AGE=100", Detail.RECOGNIZED),
        ('max-age="0"', Detail.INVALID),
        ('max-age="100"', Detail.INVALID),
        ("max-age='100'", Detail.INVALID),
        ('max-age="100', Detail.INVALID),
        ('max-age=100"', Detail.INVALID),
        ("max-age=", Detail.INVALID),
        ("max-age", Detail.INVALID),
        ("max-age=+1", Detail.INVALID),
        ("max-age=-1", Detail.INVALID),
        ("max-age=1.5", Detail.INVALID),
        ("max-age=1e3", Detail.INVALID),
        ("max-age=1 00", Detail.INVALID),
        ("max-age=\u0661\u0660\u0660", Detail.INVALID),
        ("max-age=1; MAX-AGE=2", Detail.INVALID),
        ("max-age=1; =2", Detail.INVALID),
        ("max-age=1; bad directive", Detail.INVALID),
        ("max-age=1; includeSubDomains=1", Detail.INVALID),
    ],
)
def test_hsts_requires_unquoted_decimal_max_age(value: str, detail: Detail) -> None:
    outcome, result = assess_headers(
        ResponseMetadata(
            200,
            (("Strict-Transport-Security", value),),
            "text/html",
            True,
        )
    )["strict-transport-security"]
    assert result.detail == detail
    assert outcome == (Outcome.PASSED if detail == Detail.RECOGNIZED else Outcome.FINDING)
    assert result.http_status == 200


@pytest.mark.parametrize("scheme", ["https:", "http:", "data:", "HTTPS:"])
@pytest.mark.parametrize("directive", ["script-src", "script-src-elem", "default-src"])
@pytest.mark.parametrize("strict_dynamic", ["", " 'strict-dynamic'"])
def test_broad_effective_script_schemes_are_configuration_findings(
    scheme: str,
    directive: str,
    strict_dynamic: str,
) -> None:
    outcome, result = assess_headers(
        ResponseMetadata(
            200,
            (("Content-Security-Policy", f"{directive} {scheme}{strict_dynamic}"),),
            "text/html",
            True,
        )
    )["content-security-policy"]
    assert outcome == Outcome.FINDING and result.detail == Detail.CSP_WEAK
    assert result.severity is not None and result.severity.value == "low"
    assert result.confidence is not None and result.confidence.value == "medium"
    assert result.remediation is not None
    assert scheme not in result.model_dump_json()


@pytest.mark.parametrize(
    ("policy", "outcome", "detail"),
    [
        ("default-src https:; script-src 'self'", Outcome.PASSED, Detail.RECOGNIZED),
        ("default-src data:; script-src 'none'", Outcome.PASSED, Detail.RECOGNIZED),
        ("script-src 'self'; script-src-elem https:", Outcome.FINDING, Detail.CSP_WEAK),
        ("default-src 'none'; script-src-elem data:", Outcome.FINDING, Detail.CSP_WEAK),
        ("script-src https:; script-src-elem 'self'", Outcome.INCONCLUSIVE, Detail.CSP_PARTIAL),
        ("default-src http:; script-src-elem 'none'", Outcome.INCONCLUSIVE, Detail.CSP_PARTIAL),
        (
            "default-src https:; script-src 'self'; script-src-elem 'none'",
            Outcome.PASSED,
            Detail.RECOGNIZED,
        ),
        ("script-src *; script-src-elem 'self'", Outcome.INCONCLUSIVE, Detail.CSP_PARTIAL),
        ("script-src blob:", Outcome.INCONCLUSIVE, Detail.CSP_PARTIAL),
        ("script-src 'strict-dynamic'", Outcome.INCONCLUSIVE, Detail.CSP_PARTIAL),
        (
            "default-src https: 'strict-dynamic'; script-src 'self'",
            Outcome.PASSED,
            Detail.RECOGNIZED,
        ),
        (
            "script-src 'self'; script-src-elem https: 'strict-dynamic'",
            Outcome.FINDING,
            Detail.CSP_WEAK,
        ),
        (
            "script-src https: 'strict-dynamic'; script-src-elem 'self'",
            Outcome.INCONCLUSIVE,
            Detail.CSP_PARTIAL,
        ),
        (
            "default-src data: 'strict-dynamic'; script-src-elem 'none'",
            Outcome.INCONCLUSIVE,
            Detail.CSP_PARTIAL,
        ),
        ("script-src 'nonce-Zml4dHVyZQ==' 'unsafe-inline'", Outcome.PASSED, Detail.RECOGNIZED),
        ("script-src 'sha256-Zml4dHVyZQ==' 'unsafe-inline'", Outcome.PASSED, Detail.RECOGNIZED),
        ("script-src https: 'nonce-Zml4dHVyZQ=='", Outcome.FINDING, Detail.CSP_WEAK),
        ("default-src data: 'sha256-Zml4dHVyZQ=='", Outcome.FINDING, Detail.CSP_WEAK),
        (
            "script-src https: 'nonce-Zml4dHVyZQ==' 'strict-dynamic'",
            Outcome.INCONCLUSIVE,
            Detail.CSP_PARTIAL,
        ),
        (
            "default-src data: 'sha256-Zml4dHVyZQ==' 'strict-dynamic'",
            Outcome.INCONCLUSIVE,
            Detail.CSP_PARTIAL,
        ),
        (
            "script-src-elem http: 'nonce-Zml4dHVyZQ==' 'strict-dynamic'",
            Outcome.INCONCLUSIVE,
            Detail.CSP_PARTIAL,
        ),
        (
            "script-src 'nonce-Zml4dHVyZQ==' 'strict-dynamic'; script-src-elem https:",
            Outcome.FINDING,
            Detail.CSP_WEAK,
        ),
        (
            "script-src https: 'nonce-Zml4dHVyZQ==' 'strict-dynamic'; "
            "script-src-elem data: 'strict-dynamic'",
            Outcome.FINDING,
            Detail.CSP_WEAK,
        ),
        (
            "script-src 'nonce-Zml4dHVyZQ==' 'strict-dynamic'; script-src-elem 'self'",
            Outcome.INCONCLUSIVE,
            Detail.CSP_PARTIAL,
        ),
    ],
)
def test_csp_script_fallbacks_and_nonce_context(
    policy: str,
    outcome: Outcome,
    detail: Detail,
) -> None:
    actual, result = assess_headers(
        ResponseMetadata(
            200,
            (("Content-Security-Policy", policy),),
            "text/html",
            True,
        )
    )["content-security-policy"]
    assert actual == outcome and result.detail == detail
    assert "Zml4dHVyZQ" not in result.model_dump_json()
    if outcome != Outcome.FINDING:
        assert result.severity is None and result.confidence is None
