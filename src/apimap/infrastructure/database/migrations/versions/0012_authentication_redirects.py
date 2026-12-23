"""Conservative redirect interpretation with a fixed diagnostic and guarded downgrade."""

from alembic import op

revision = "0012_authentication_redirects"
down_revision = "0011_authentication_comparison"
branch_labels = None
depends_on = None

_PREVIOUS_RESULT_CHECK = (
    "(CASE WHEN jsonb_typeof(result) = 'object' THEN octet_length(result::text) <= 1024 "
    "AND result - ARRAY['reason','severity','confidence','http_status','detail','remedia"
    "tion','advertised_methods','authenticated_http_status'] = '{}'::jsonb AND "
    "coalesce(result->>'reason' IN ('expectation-met','expectation-unmet','insufficient-"
    "data','prerequisite-unmet','policy-denied','budget-exhausted','transport-"
    "error','internal-error'), false) AND (result->>'http_status' IS NULL OR "
    "(jsonb_typeof(result->'http_status') = 'number' AND result->>'http_status' ~ "
    "'^[1-5][0-9]{2}$')) AND (CASE WHEN status = 'finding' THEN "
    "coalesce(result->>'severity' IN ('informational','low','medium','high','critical') "
    "AND result->>'confidence' IN ('low','medium','high'), false) ELSE "
    "result->>'severity' IS NULL AND result->>'confidence' IS NULL END) ELSE false END) "
    "AND (result->>'detail' IS NULL OR result->>'detail' IN ('The anonymous request was "
    "denied (401/403) and the authenticated request succeeded (2xx); authentication-"
    "sensitive access behavior was observed.','Both requests received successful (2xx) "
    "responses; statuses alone do not establish authentication requirements.','The "
    "anonymous request succeeded (2xx) and the authenticated request was denied "
    "(401/403); statuses alone do not establish credential validity.','Both requests "
    "were denied (401/403); statuses alone do not establish credential validity or the "
    "access policy.','The response statuses do not establish authentication-sensitive "
    "access behavior.','The HTTP exchange failed; the authentication access comparison "
    "could not complete.','Allow includes valid method tokens whose semantics this "
    "module does not assess.','OPTIONS did not include an Allow header.','OPTIONS "
    "included an empty Allow header.','Allow contains malformed or duplicate method "
    "tokens.','The server reported that OPTIONS is unsupported.','Allow contained valid "
    "method tokens; executability was not tested.','Potentially risky methods were "
    "advertised; executability was not tested.','The relevant response header is "
    "absent.','The header contains invalid syntax or an invalid required "
    "directive.','Multiple policy headers require combined-policy interpretation.','The "
    "inspected syntax and required directives were recognized.','HSTS max-age is zero, "
    "which disables this host policy.','HSTS requires an HTTPS response from a domain "
    "host.','This control is assessed only on HTML or XHTML documents.','The response "
    "status or media type is insufficient for this check.','The effective script source "
    "list explicitly permits broad script execution.','The policy requires deeper "
    "browser or application-context analysis.','The header is absent; browser defaults "
    "and application needs determine impact.','The effective referrer policy permits "
    "full URLs across origins.','The syntax is recognized; feature allowlists require "
    "application context.','This endpoint is outside the module selection.','This task "
    "does not reference a concrete approved GET endpoint.','The HTTP exchange failed; "
    "response configuration could not be assessed.','The request budget prevented this "
    "assessment request.')) AND (result->>'remediation' IS NULL OR "
    "result->>'remediation' IN ('Review route method configuration and restrict "
    "unnecessary advertised methods.','Configure a valid positive HSTS max-age on HTTPS "
    "responses after reviewing host coverage.','Define and validate a CSP matching the "
    "document''s actual script and resource requirements.','Serve accurate Content-Type "
    "values and configure X-Content-Type-Options as nosniff.','Choose a valid referrer "
    "policy that limits URL disclosure for this application.','Use valid Permissions-"
    "Policy syntax with feature allowlists appropriate to the app.')) AND (NOT result ? "
    "'advertised_methods' OR CASE WHEN jsonb_typeof(result->'advertised_methods') = "
    "'array' THEN jsonb_array_length(result->'advertised_methods') <= 9 AND "
    'result->\'advertised_methods\' <@ \'["GET", "HEAD", "POST", "PUT", "DELETE", '
    '"CONNECT", "OPTIONS", "TRACE", "PATCH"]\'::jsonb ELSE false END) AND '
    "(result->>'authenticated_http_status' IS NULL OR "
    "(jsonb_typeof(result->'authenticated_http_status') = 'number' AND "
    "result->>'authenticated_http_status' ~ '^[1-5][0-9]{2}$'))"
)
_RESULT_CHECK = (
    "(CASE WHEN jsonb_typeof(result) = 'object' THEN octet_length(result::text) <= 1024 "
    "AND result - ARRAY['reason','severity','confidence','http_status','detail','remedia"
    "tion','advertised_methods','authenticated_http_status'] = '{}'::jsonb AND "
    "coalesce(result->>'reason' IN ('expectation-met','expectation-unmet','insufficient-"
    "data','prerequisite-unmet','policy-denied','budget-exhausted','transport-"
    "error','internal-error'), false) AND (result->>'http_status' IS NULL OR "
    "(jsonb_typeof(result->'http_status') = 'number' AND result->>'http_status' ~ "
    "'^[1-5][0-9]{2}$')) AND (CASE WHEN status = 'finding' THEN "
    "coalesce(result->>'severity' IN ('informational','low','medium','high','critical') "
    "AND result->>'confidence' IN ('low','medium','high'), false) ELSE "
    "result->>'severity' IS NULL AND result->>'confidence' IS NULL END) ELSE false END) "
    "AND (result->>'detail' IS NULL OR result->>'detail' IN ('Redirects occurred; final "
    "response statuses cannot establish authentication-sensitive access.','The anonymous"
    " request was denied (401/403) and the authenticated request succeeded (2xx); "
    "authentication-sensitive access behavior was observed.','Both requests received "
    "successful (2xx) responses; statuses alone do not establish authentication "
    "requirements.','The anonymous request succeeded (2xx) and the authenticated request"
    " was denied (401/403); statuses alone do not establish credential validity.','Both "
    "requests were denied (401/403); statuses alone do not establish credential validity"
    " or the access policy.','The response statuses do not establish authentication-"
    "sensitive access behavior.','The HTTP exchange failed; the authentication access "
    "comparison could not complete.','Allow includes valid method tokens whose semantics"
    " this module does not assess.','OPTIONS did not include an Allow header.','OPTIONS "
    "included an empty Allow header.','Allow contains malformed or duplicate method "
    "tokens.','The server reported that OPTIONS is unsupported.','Allow contained valid "
    "method tokens; executability was not tested.','Potentially risky methods were "
    "advertised; executability was not tested.','The relevant response header is "
    "absent.','The header contains invalid syntax or an invalid required "
    "directive.','Multiple policy headers require combined-policy interpretation.','The "
    "inspected syntax and required directives were recognized.','HSTS max-age is zero, "
    "which disables this host policy.','HSTS requires an HTTPS response from a domain "
    "host.','This control is assessed only on HTML or XHTML documents.','The response "
    "status or media type is insufficient for this check.','The effective script source "
    "list explicitly permits broad script execution.','The policy requires deeper "
    "browser or application-context analysis.','The header is absent; browser defaults "
    "and application needs determine impact.','The effective referrer policy permits "
    "full URLs across origins.','The syntax is recognized; feature allowlists require "
    "application context.','This endpoint is outside the module selection.','This task "
    "does not reference a concrete approved GET endpoint.','The HTTP exchange failed; "
    "response configuration could not be assessed.','The request budget prevented this "
    "assessment request.')) AND (result->>'remediation' IS NULL OR "
    "result->>'remediation' IN ('Review route method configuration and restrict "
    "unnecessary advertised methods.','Configure a valid positive HSTS max-age on HTTPS "
    "responses after reviewing host coverage.','Define and validate a CSP matching the "
    "document''s actual script and resource requirements.','Serve accurate Content-Type "
    "values and configure X-Content-Type-Options as nosniff.','Choose a valid referrer "
    "policy that limits URL disclosure for this application.','Use valid Permissions-"
    "Policy syntax with feature allowlists appropriate to the app.')) AND (NOT result ? "
    "'advertised_methods' OR CASE WHEN jsonb_typeof(result->'advertised_methods') = "
    "'array' THEN jsonb_array_length(result->'advertised_methods') <= 9 AND "
    'result->\'advertised_methods\' <@ \'["GET", "HEAD", "POST", "PUT", "DELETE", '
    '"CONNECT", "OPTIONS", "TRACE", "PATCH"]\'::jsonb ELSE false END) AND '
    "(result->>'authenticated_http_status' IS NULL OR "
    "(jsonb_typeof(result->'authenticated_http_status') = 'number' AND "
    "result->>'authenticated_http_status' ~ '^[1-5][0-9]{2}$'))"
)


def upgrade() -> None:
    op.drop_constraint("ck_check_executions_result", "check_executions", type_="check")
    op.create_check_constraint("ck_check_executions_result", "check_executions", _RESULT_CHECK)


def downgrade() -> None:
    op.execute("LOCK TABLE check_executions IN ACCESS EXCLUSIVE MODE")
    op.execute(
        "DO $$ BEGIN IF EXISTS (SELECT 1 FROM check_executions WHERE result->>'detail' = "
        "'Redirects occurred; final response statuses cannot establish authentication-"
        "sensitive access.') THEN RAISE EXCEPTION 'Remove redirected comparison observations"
        " explicitly before downgrade'; END IF; END $$"
    )
    op.drop_constraint("ck_check_executions_result", "check_executions", type_="check")
    op.create_check_constraint(
        "ck_check_executions_result", "check_executions", _PREVIOUS_RESULT_CHECK
    )
