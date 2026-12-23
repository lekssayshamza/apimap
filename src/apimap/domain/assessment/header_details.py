"""Fixed safe explanations and remediation for response configuration observations."""

from enum import StrEnum


class HeaderDetail(StrEnum):
    ALLOW_MISSING = "OPTIONS did not include an Allow header."
    ALLOW_EMPTY = "OPTIONS included an empty Allow header."
    ALLOW_UNSUPPORTED = (
        "Allow includes valid method tokens whose semantics this module does not assess."
    )
    ALLOW_INVALID = "Allow contains malformed or duplicate method tokens."
    OPTIONS_UNSUPPORTED = "The server reported that OPTIONS is unsupported."
    METHODS_ADVERTISED = "Allow contained valid method tokens; executability was not tested."
    RISKY_ADVERTISED = "Potentially risky methods were advertised; executability was not tested."
    MISSING = "The relevant response header is absent."
    INVALID = "The header contains invalid syntax or an invalid required directive."
    MULTIPLE = "Multiple policy headers require combined-policy interpretation."
    RECOGNIZED = "The inspected syntax and required directives were recognized."
    HSTS_DISABLED = "HSTS max-age is zero, which disables this host policy."
    HTTPS_ONLY = "HSTS requires an HTTPS response from a domain host."
    DOCUMENT_ONLY = "This control is assessed only on HTML or XHTML documents."
    RESPONSE_CONTEXT = "The response status or media type is insufficient for this check."
    CSP_WEAK = "The effective script source list explicitly permits broad script execution."
    CSP_PARTIAL = "The policy requires deeper browser or application-context analysis."
    BROWSER_DEFAULT = (
        "The header is absent; browser defaults and application needs determine impact."
    )
    REFERRER_UNSAFE = "The effective referrer policy permits full URLs across origins."
    PERMISSIONS_CONTEXT = (
        "The syntax is recognized; feature allowlists require application context."
    )
    UNSELECTED = "This endpoint is outside the module selection."
    GET_ONLY = "This task does not reference a concrete approved GET endpoint."
    TRANSPORT = "The HTTP exchange failed; response configuration could not be assessed."
    BUDGET = "The request budget prevented this assessment request."


class HeaderRemediation(StrEnum):
    METHODS = "Review route method configuration and restrict unnecessary advertised methods."
    HSTS = (
        "Configure a valid positive HSTS max-age on HTTPS responses after reviewing host coverage."
    )
    CSP = (
        "Define and validate a CSP matching the document's actual script and resource requirements."
    )
    NOSNIFF = "Serve accurate Content-Type values and configure X-Content-Type-Options as nosniff."
    REFERRER = "Choose a valid referrer policy that limits URL disclosure for this application."
    PERMISSIONS = (
        "Use valid Permissions-Policy syntax with feature allowlists appropriate to the app."
    )
