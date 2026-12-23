"""Conservative, bounded HTTP configuration interpretation without retaining header values."""

import re

from apimap.domain.assessment.header_details import HeaderDetail as Detail
from apimap.domain.assessment.header_details import HeaderRemediation as Remediation
from apimap.domain.assessment.modules import ResponseMetadata
from apimap.domain.assessment.scans import CheckResult, Confidence, Outcome, ResultReason, Severity
from apimap.domain.endpoints import Method

_TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", re.ASCII)
_SCHEME_SOURCE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:")
_BROAD_SCRIPT_SCHEMES = frozenset({"http:", "https:", "data:"})
_POLICY_NAME = re.compile(r"[a-zA-Z][a-zA-Z0-9-]*")
_REFERRERS = frozenset(
    {
        "no-referrer",
        "no-referrer-when-downgrade",
        "origin",
        "origin-when-cross-origin",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
        "unsafe-url",
    }
)
_REASONS = {
    Outcome.PASSED: ResultReason.EXPECTATION_MET,
    Outcome.FINDING: ResultReason.EXPECTATION_UNMET,
    Outcome.INCONCLUSIVE: ResultReason.INSUFFICIENT_DATA,
    Outcome.SKIPPED: ResultReason.PREREQUISITE_UNMET,
}
type Assessment = tuple[Outcome, CheckResult]


def _result(
    response: ResponseMetadata,
    status: Outcome,
    detail: Detail,
    remediation: Remediation | None = None,
    methods: tuple[Method, ...] = (),
) -> Assessment:
    return status, CheckResult(
        reason=_REASONS[status],
        detail=detail,
        remediation=remediation,
        http_status=response.status,
        advertised_methods=methods,
        severity=Severity.LOW if status == Outcome.FINDING else None,
        confidence=Confidence.MEDIUM if status == Outcome.FINDING else None,
    )


def _values(response: ResponseMetadata, name: str) -> tuple[str, ...]:
    return tuple(value for key, value in response.headers if key.lower() == name)


def assess_methods(response: ResponseMetadata) -> Assessment:
    if response.status in (405, 501):
        return _result(response, Outcome.INCONCLUSIVE, Detail.OPTIONS_UNSUPPORTED)
    if not 200 <= response.status < 300:
        return _result(response, Outcome.INCONCLUSIVE, Detail.RESPONSE_CONTEXT)
    values = _values(response, "allow")
    if not values:
        return _result(response, Outcome.INCONCLUSIVE, Detail.ALLOW_MISSING)
    if sum(len(value) for value in values) > 4096:
        return _result(response, Outcome.INCONCLUSIVE, Detail.ALLOW_INVALID)
    if not any(value.strip() for value in values):
        return _result(response, Outcome.INCONCLUSIVE, Detail.ALLOW_EMPTY)
    tokens = [token.strip() for value in values for token in value.split(",")]
    normalized = [token.upper() for token in tokens]
    if (
        len(tokens) > 32
        or any(not _TOKEN.fullmatch(token) for token in tokens)
        or len(set(normalized)) != len(normalized)
    ):
        return _result(response, Outcome.INCONCLUSIVE, Detail.ALLOW_INVALID)
    methods = tuple(sorted((Method(token) for token in normalized if token in Method), key=str))
    if any(token not in Method for token in normalized):
        return _result(response, Outcome.INCONCLUSIVE, Detail.ALLOW_UNSUPPORTED, methods=methods)
    if set(methods) & {Method.TRACE, Method.CONNECT, Method.PUT, Method.DELETE}:
        return _result(
            response, Outcome.INCONCLUSIVE, Detail.RISKY_ADVERTISED, Remediation.METHODS, methods
        )
    return _result(response, Outcome.PASSED, Detail.METHODS_ADVERTISED, methods=methods)


def _hsts(value: str) -> Detail:
    directives: dict[str, str | None] = {}
    for directive in value.split(";"):
        directive = directive.strip()
        if not directive:
            continue
        parts = directive.split("=", 1)
        name = parts[0].lower()
        if not _TOKEN.fullmatch(name) or name in directives:
            return Detail.INVALID
        argument = parts[1].strip() if len(parts) == 2 else None
        directives[name] = argument
    age = directives.get("max-age")
    if age is None or re.fullmatch(r"[0-9]+", age) is None:
        return Detail.INVALID
    if "includesubdomains" in directives and directives["includesubdomains"] is not None:
        return Detail.INVALID
    return Detail.HSTS_DISABLED if not age.strip("0") else Detail.RECOGNIZED


def _csp(value: str) -> Detail:
    directives: dict[str, tuple[str, ...]] = {}
    for directive in value.split(";"):
        tokens = directive.split()
        if not tokens:
            continue
        name, *source_tokens = tokens
        if not _POLICY_NAME.fullmatch(name):
            return Detail.INVALID
        if any(
            token.count("'") not in (0, 2)
            or ("'" in token and not (token.startswith("'") and token.endswith("'")))
            for token in source_tokens
        ):
            return Detail.INVALID
        # CSP specifies that subsequent duplicate directives are ignored.
        directives.setdefault(name.lower(), tuple(source_tokens))
    sources = directives.get(
        "script-src-elem", directives.get("script-src", directives.get("default-src"))
    )
    if sources is None:
        return Detail.CSP_PARTIAL
    if "'none'" in sources and len(sources) != 1:
        return Detail.INVALID
    for token in sources:
        if token.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) and (
            re.fullmatch(r"'(?:nonce-|sha(?:256|384|512)-)[A-Za-z0-9+/_-]+=*'", token) is None
        ):
            return Detail.INVALID
    has_nonce_or_hash = any(
        token.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for token in sources
    )
    if "'strict-dynamic'" in sources and has_nonce_or_hash:
        # Trust propagation needs browser-context analysis; the keyword alone
        # must not conceal explicitly broad sources without a trust root.
        return Detail.CSP_PARTIAL
    script_sources = directives.get("script-src", directives.get("default-src", ()))
    if (
        "*" in sources
        or any(token.lower() in _BROAD_SCRIPT_SCHEMES for token in sources)
        or "'unsafe-eval'" in script_sources
        or ("'unsafe-inline'" in sources and not has_nonce_or_hash)
    ):
        return Detail.CSP_WEAK
    if "'strict-dynamic'" in sources or any(_SCHEME_SOURCE.fullmatch(token) for token in sources):
        return Detail.CSP_PARTIAL
    if "script-src-elem" in directives and (
        "'strict-dynamic'" in script_sources
        or "*" in script_sources
        or any(_SCHEME_SOURCE.fullmatch(token) for token in script_sources)
    ):
        # Element restrictions do not resolve other script execution contexts.
        return Detail.CSP_PARTIAL
    # An empty source list blocks resources. This remains a limited syntax assessment.
    return Detail.RECOGNIZED


def _referrer(value: str) -> Detail:
    effective = next(
        (token.strip() for token in reversed(value.split(",")) if token.strip() in _REFERRERS), None
    )
    if effective is None:
        return Detail.INVALID
    return Detail.REFERRER_UNSAFE if effective == "unsafe-url" else Detail.RECOGNIZED


def _permissions(value: str) -> Detail:
    entries = value.split(",")
    names: set[str] = set()
    for entry in entries:
        match = re.fullmatch(r"\s*([a-z][a-z0-9-]*)\s*=\s*(\*|\([^()]*\))\s*", entry)
        if match is None or match[1] in names:
            return Detail.INVALID
        names.add(match[1])
        allowlist = match[2]
        if allowlist != "*":
            tokens = allowlist[1:-1].split()
            if any(
                token != "self" and re.fullmatch(r'"https?://[^\s"/]+(?::[0-9]+)?"', token) is None
                for token in tokens
            ):
                return Detail.INVALID
    return Detail.PERMISSIONS_CONTEXT


def assess_headers(response: ResponseMetadata) -> dict[str, Assessment]:
    parsers = {
        "strict-transport-security": (_hsts, Remediation.HSTS),
        "content-security-policy": (_csp, Remediation.CSP),
        "x-content-type-options": (
            lambda value: Detail.RECOGNIZED if value.lower() == "nosniff" else Detail.INVALID,
            Remediation.NOSNIFF,
        ),
        "referrer-policy": (_referrer, Remediation.REFERRER),
        "permissions-policy": (_permissions, Remediation.PERMISSIONS),
    }
    assessments: dict[str, Assessment] = {}
    document = response.content_type in ("text/html", "application/xhtml+xml")
    for key, (parse, remediation) in parsers.items():
        values = _values(response, key)
        if key == "strict-transport-security" and (not response.https or not response.hsts_host):
            assessment = _result(response, Outcome.SKIPPED, Detail.HTTPS_ONLY)
        elif not 200 <= response.status < 300:
            assessment = _result(response, Outcome.INCONCLUSIVE, Detail.RESPONSE_CONTEXT)
        elif (
            key in ("content-security-policy", "referrer-policy", "permissions-policy")
            and not document
        ):
            detail = Detail.DOCUMENT_ONLY if response.content_type else Detail.RESPONSE_CONTEXT
            assessment = _result(response, Outcome.SKIPPED, detail)
        elif len(values) > 1:
            assessment = _result(response, Outcome.INCONCLUSIVE, Detail.MULTIPLE)
        elif not values:
            if key in ("referrer-policy", "permissions-policy"):
                assessment = _result(response, Outcome.INCONCLUSIVE, Detail.BROWSER_DEFAULT)
            else:
                assessment = _result(response, Outcome.FINDING, Detail.MISSING, remediation)
        elif len(values[0]) > 4096 or any(ord(char) < 32 or ord(char) == 127 for char in values[0]):
            assessment = _result(response, Outcome.INCONCLUSIVE, Detail.INVALID)
        else:
            detail = parse(values[0].strip())
            if detail in (
                Detail.INVALID,
                Detail.HSTS_DISABLED,
                Detail.CSP_WEAK,
                Detail.REFERRER_UNSAFE,
            ):
                assessment = _result(response, Outcome.FINDING, detail, remediation)
            elif detail in (Detail.CSP_PARTIAL, Detail.PERMISSIONS_CONTEXT):
                assessment = _result(response, Outcome.INCONCLUSIVE, detail)
            else:
                assessment = _result(response, Outcome.PASSED, detail)
        assessments[key] = assessment
    return assessments
