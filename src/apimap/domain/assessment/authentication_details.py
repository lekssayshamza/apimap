"""Fixed status-only explanations that disclose no authentication profile metadata."""

from enum import StrEnum


class AuthenticationDetail(StrEnum):
    REDIRECTED = (
        "Redirects occurred; final response statuses cannot establish "
        "authentication-sensitive access."
    )
    ACCESS_OBSERVED = (
        "The anonymous request was denied (401/403) and the authenticated request succeeded "
        "(2xx); authentication-sensitive access behavior was observed."
    )
    BOTH_SUCCESSFUL = (
        "Both requests received successful (2xx) responses; statuses alone do not establish "
        "authentication requirements."
    )
    AUTHENTICATED_DENIED = (
        "The anonymous request succeeded (2xx) and the authenticated request was denied "
        "(401/403); statuses alone do not establish credential validity."
    )
    BOTH_DENIED = (
        "Both requests were denied (401/403); statuses alone do not establish credential "
        "validity or the access policy."
    )
    STATUS_CONTEXT = (
        "The response statuses do not establish authentication-sensitive access behavior."
    )
    TRANSPORT = "The HTTP exchange failed; the authentication access comparison could not complete."
