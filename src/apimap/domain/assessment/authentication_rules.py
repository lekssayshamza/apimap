"""Conservative authentication access interpretation using only final HTTP statuses."""

from apimap.domain.assessment.authentication_details import AuthenticationDetail as Detail
from apimap.domain.assessment.scans import CheckResult, Outcome, ResultReason


def compare_access(
    anonymous: int,
    authenticated: int,
    *,
    anonymous_redirected: bool = False,
    authenticated_redirected: bool = False,
) -> tuple[Outcome, CheckResult]:
    anonymous_denied = anonymous in (401, 403)
    authenticated_denied = authenticated in (401, 403)
    anonymous_successful = 200 <= anonymous <= 299
    authenticated_successful = 200 <= authenticated <= 299
    if anonymous_redirected or authenticated_redirected:
        detail = Detail.REDIRECTED
    elif anonymous_denied and authenticated_successful:
        detail = Detail.ACCESS_OBSERVED
    elif anonymous_successful and authenticated_successful:
        detail = Detail.BOTH_SUCCESSFUL
    elif anonymous_successful and authenticated_denied:
        detail = Detail.AUTHENTICATED_DENIED
    elif anonymous_denied and authenticated_denied:
        detail = Detail.BOTH_DENIED
    else:
        detail = Detail.STATUS_CONTEXT
    passed = detail == Detail.ACCESS_OBSERVED
    return Outcome.PASSED if passed else Outcome.INCONCLUSIVE, CheckResult(
        reason=ResultReason.EXPECTATION_MET if passed else ResultReason.INSUFFICIENT_DATA,
        http_status=anonymous,
        authenticated_http_status=authenticated,
        detail=detail,
    )
