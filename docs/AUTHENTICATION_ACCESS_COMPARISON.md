# Authentication Access Comparison

The built-in `authentication-access-comparison` module, version `1.0.0`, compares
final response statuses for anonymous and explicitly authenticated GET requests.
It runs in active mode at low risk, with endpoint tasks and the approved-endpoints,
safe-http, and selected-authentication capabilities. Its sole stable check key is
`authentication-access-comparison`.

## Selection and use

Select the module in a project-owned custom profile using
`ModuleSelection(module_id="authentication-access-comparison")`. Profile settings
must use `Mode.ACTIVE` and allow low risk. Built-in presets retain their empty
module selections. `BUILTIN_REGISTRY.list()` exposes its declaration, and the
existing `Assessment` service creates, retrieves, and lists custom profiles.
The existing scan commands run the resulting profile:

```sh
apimap --project example scan start --target TARGET_UUID --profile PROFILE_UUID \
  --endpoint ENDPOINT_UUID --authentication AUTH_PROFILE_UUID --confirm-authorized
```

Exactly one explicitly selected authentication profile is required. The generic
declaration field `max_authentication_profiles=1`, together with the selected
authentication prerequisite, enforces this before scan creation. Zero or multiple
profiles produce a validation error. Other modules retain their existing limits,
and the global maximum remains 16. The selected UUID, the module's limit, and its
derived `requires_authentication` prerequisite are pinned in the immutable snapshot
and checked again at execution and resume. Required authentication needs at least
one reference even when no maximum is declared.

Historical snapshots without the prerequisite pin remain readable. Execution treats
the missing historical prerequisite as false in a temporary comparison projection,
while capture still validates current declarations. A current authentication
requirement rejects the legacy plan even when it contains authentication UUIDs.
Stored snapshots remain unchanged; create a new scan for the changed prerequisite.
New snapshots explicitly pin both true and false, so adding or removing the
capability is detected during revalidation.

The optional `endpoints` configuration is a tuple of at most 128 unique endpoint
UUIDs. An empty tuple selects all approved GET endpoints in the scan snapshot;
explicit selections must be a subset. Invalid selections are rejected. Templates
are skipped because their expansion is outside this module. Each eligible task
sends one anonymous GET followed by one GET with the sole selected profile UUID.
Only completed comparisons are emitted. There are no additional methods or retries.

## Interpretation

Only 401 and 403 count as denials, and only 200–299 count as successful responses.
The following status matrix applies only when both requests complete without redirects.
If either request redirects, the comparison is inconclusive regardless of final
statuses, with a fixed explanation that redirects prevent establishing
authentication-sensitive access. Both final status codes remain in the evidence.

| Anonymous | Authenticated | Outcome |
| --- | --- | --- |
| 401/403 | 2xx | Passed: authentication-sensitive access behavior observed |
| 2xx | 2xx | Inconclusive: authentication requirements remain unknown |
| 2xx | 401/403 | Inconclusive: the statuses differ; credential validity remains unknown |
| 401/403 | 401/403 | Inconclusive: both requests were denied |
| Any other combination | Any | Inconclusive: insufficient response context |

Version 1 produces no findings, severity, confidence, or vulnerability remediation.
A passed comparison does not establish authorization correctness, role enforcement,
credential validity beyond observable statuses, or application access-control design.
Two successes do not establish an authentication bypass. Login pages, caches,
time-dependent behavior, and application-specific status conventions can
limit interpretation. The module does not compare content or prove that two
responses represent the same resource.

## Evidence and execution safety

Evidence contains a fixed reason and diagnostic, `http_status` for the anonymous
response, and `authenticated_http_status` for the authenticated response. Both status
fields accept only integers from 100 to 599. Results contain no response bodies,
hashes, header values, redirect URLs, credentials, profile names, or profile UUIDs.
The selected profile UUID already belongs to the scan snapshot. An unset authenticated
status is omitted when serializing older observation types.
The HTTP port exposes only a `redirected` boolean for redirect metadata. Redirect
URLs, locations, queries, and fragments do not enter the assessment context.

The existing HTTP adapter resolves and decrypts credentials privately. It rechecks
selection, ownership, scope, authorization, profile existence and the profile revision
during an authenticated exchange. Credentials are resolved when the authenticated
call begins; a revision change after resolution stops subsequent authenticated hops.
Deleting a selected profile prevents further use. Authenticated redirects retain
same-origin and HTTPS downgrade protections. HTTPS is required outside literal
loopback. Anonymous requests do not inherit credentials or cookies.

Every admitted HTTP hop, including redirects for both requests, consumes the existing
durable scan and task budgets. Cancellation, authorization revocation, lease fencing,
shared concurrency, and pacing retain the executor's policies. A transport failure
produces an error observation; budget exhaustion produces a skipped observation.
Neither contains partial comparison statuses. Execution-control failures propagate
to the orchestrator.

An interruption between requests leaves no completed comparison. Resume may repeat
the anonymous GET and consumes the original remaining budget. Persisted completed
check keys prevent repeating or duplicating a finished observation, even if its task
was interrupted before completion.
Historical completed observations retain their recorded interpretation. Older
status-only evidence cannot establish whether redirects happened; create a new scan
to apply the corrected redirect interpretation.

Revision `0011_authentication_comparison` extends the fixed JSONB vocabulary while
preserving the 1,024-byte limit and M9A evidence. Downgrade locks the check table and
refuses while any result contains the new field, even JSON null, or a new diagnostic.
Historical evidence is never deleted or rewritten by migration.
Revision `0012_authentication_redirects` adds only the fixed redirect diagnostic to
the result constraint and refuses downgrade while that diagnostic remains. Its
previous constraint exactly matches revision 0011; both older migrations are preserved.
