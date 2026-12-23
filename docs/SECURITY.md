# Security Architecture and Threat Model

## 1. Security objectives

APIMAP must:
1. Avoid sending requests outside explicitly authorized scope.
2. Avoid unintended destructive or excessive testing.
3. Protect stored credentials.
4. Prevent secret leakage through logs, reports, errors, and evidence.
5. Preserve integrity and traceability of findings/evidence.
6. Isolate project and target data.
7. Fail safely when scope, DNS, TLS, or authorization cannot be validated.

## 2. Threat model

Assets:
- API credentials and session tokens.
- Target scope and authorization configuration.
- HTTP request/response evidence.
- Findings and assessment history.
- Local database and encryption key.
- Integrity of reports and evidence.

Threat actors/events:
- Accidental user misconfiguration.
- Malicious or compromised target returning hostile content.
- Redirect to an out-of-scope host.
- DNS rebinding or resolution changes.
- SSRF-like access to local/private services.
- Malicious JavaScript/OpenAPI documents.
- Database or evidence-file tampering.
- Local unprivileged user attempting to read secrets.
- Dependency compromise.

Assumptions:
- Initial deployment is single-user on a local workstation.
- A fully compromised local account/root user can generally access APIMAP runtime memory and files; APIMAP does not claim protection against full host compromise.
- Target authorization is the user's responsibility; APIMAP enforces configured boundaries but cannot independently prove legal authorization.

## 3. Credential management

Masked terminal prompts collect secrets for Bearer, API key, Basic, custom header,
and session cookie profiles. PostgreSQL stores ciphertext encrypted with AES-256-GCM.
Associated data binds the format version, project, target, profile, and authentication
method. The workspace key is separate from PostgreSQL in a regular mode-0600 file
under the owner-only configuration directory. Lost keys make existing credentials
unrecoverable. Separation protects against database-only disclosure. It does not protect
against compromise of the user's process or OS account.

An explicitly authorized GET test selects a single profile and approved endpoint.
The shared transport rechecks scope and denies cross-origin authenticated redirects.
Requests use HTTPS outside literal loopback. Audit and CLI output carry metadata only.
Key rotation, backup and restore tooling, OAuth2, and authenticated vulnerability scanning
are deferred. [Authentication guide](AUTHENTICATION.md)

## 4. Scope enforcement

All outbound requests must pass through one centralized policy engine.

Registration, editing, and preview apply the offline URL policy. They reject malformed HTTP authorities, embedded credentials, and ambiguous path encodings. Scheme and effective port must match the registered root. Additional hosts and subdomains still pass the path policy. Exclusions always take precedence. The transport applies the same evaluator before every connection, then separately checks destination addresses. The configured PostgreSQL connection is independent of target URL evaluation. [Scope guide](SCOPE_MANAGEMENT.md)

Scope model:
- Allowed hostnames.
- Explicit subdomain inclusion.
- Excluded hostnames.
- Allowed/excluded paths.
- Allowed schemes.
- Separate per-target exceptions for RFC 1918 and IPv6 ULA destinations, and for loopback.

Rules:
- Subdomains are excluded by default.
- Host matching uses parsed, canonical hostnames and label boundaries, never naive suffix/prefix matching.
- Exclusions override inclusions.
- Normalize internationalized hostnames consistently.
- Reject ambiguous or malformed URLs.
- Restrict schemes to HTTP/HTTPS; HTTPS should be the normal default.
- Validate every redirect destination and path.
- Do not forward credentials to a different origin unless explicitly and safely configured.
- Bound redirect count and detect loops.

### DNS and IP protections
- Block loopback, link-local, multicast, unspecified, and prohibited special-purpose ranges by default.
- Private/internal ranges require explicit authorization.
- Validate actual connection destination, not only a preliminary DNS lookup.
- Prevent DNS rebinding by binding validation to the address used by the connection or using a custom transport/resolver strategy with tested guarantees.
- Revalidate on new connections and redirects.
- Test IPv4, IPv6, mixed DNS answers, CNAME chains, and changes between resolution and connection.
- Never claim SSRF/DNS-rebinding protection based only on a preflight `getaddrinfo` check.

The aiohttp connector consumes the numeric addresses returned by APIMAP's resolver directly. The resolver rejects a mixed answer set when any address is prohibited. IP literal URLs take a separate validation path because aiohttp skips DNS for literals. Connection reuse and connector DNS caching are disabled. The hostname stays on the request for TLS. DNS rebinding tests observe the actual destination on a controlled server and check that a subsequent prohibited result set prevents connection. [Transport guide](HTTP_TRANSPORT.md) · [ADR 0005](adr/0005-http-transport.md)

Milestone 3 uses the offline scope policy for manual registrations and approvals. A route template is approvable only when its fixed prefix is covered and no possible parameter expansion overlaps an exclusion. Imports may add pending rows outside scope for review. Current scope and lifecycle are checked in the same transaction as an approval. A past approval confers no transport authorization. [Inventory guide](ENDPOINT_INVENTORY.md)

## 5. HTTP execution safety

Milestone 4 provides an internal service for explicit GET requests. It follows each accepted redirect through fresh target policy and address validation. TLS verification and hostname checks remain enabled. The service uses no proxy, authentication, cookie storage, or HTTP retries. Per-instance limits govern concurrency, pacing, and the number of attempts. Response bytes and headers are bounded. The response envelope omits query values and arbitrary headers, and its body is excluded from its representation. [Transport guide](HTTP_TRANSPORT.md)

Requirements for future execution workflows:
- TLS certificate and hostname verification enabled.
- Explicit connect/read/write/pool timeouts.
- Bounded response sizes and request bodies.
- Bounded concurrency.
- Per-target rate limiting.
- Per-scan request budget.
- Bounded redirects with per-hop scope validation.
- Controlled retries only for eligible transient failures and safe operations.
- No automatic brute force.
- No unrestricted fuzzing.
- No destructive requests by default.
- No uncontrolled request multiplication.
- Graceful cancellation.
- Clear distinction between transport errors and security findings.

Do not automatically retry non-idempotent requests. Avoid changing state during discovery.

## 6. Active assessment authorization

- Passive and active modes are distinct.
- Active mode requires explicit authorization confirmation.
- Show target, effective scope, approved endpoint count, profile, modules, authentication profiles, rate limit, and request budget before confirmation.
- Require a deliberate confirmation phrase or equivalent explicit interactive action.
- `--yes` must not bypass active authorization.
- Non-interactive automation requires a dedicated explicit authorization acknowledgement, not a generic skip-prompts option.
- Persist authorization metadata and the exact scope/configuration snapshot.
- On resume, revalidate current scope and authorization context. If changed or expired according to policy, require reconfirmation.
- Endpoint approval and target authorization are separate controls.
- Auto-approval never implies permission for active testing.

M8A records the local actor UID, effective scope, selected endpoint and authentication
UUIDs, and an explicit acknowledgment timestamp for active plans. These records
capture plan creation. M8B is responsible for confirmation at execution time and
revalidation against current scope, approvals, authentication references, and limits.

The module contract provides endpoint-scoped HTTP access and opaque authentication
references. The execution HTTP adapter owns credential attachment, live authorization,
and budget enforcement. Module code is trusted built-in Python. The typed
context boundary gives it no persistence, credential retrieval, or filesystem
capability and does not constitute a sandbox.

Assessment configuration permits switches and bounded integers declared in code.
Snapshots retain query-free scope roots, normalized rules, and stable IDs. Profile
names and registered scope paths are public metadata. Check results accept only
fixed reason codes, ratings, and optional numeric HTTP statuses. The application
and database reject free-form result fields, including headers, cookies, and bodies.

Authentication Access Comparison requires active authorization and exactly one
selected target-owned authentication profile. It performs anonymous GET followed
by explicitly authenticated GET through the existing adapter. Its status-only
results contain fixed explanations and no credential data, profile names, URLs,
headers, or response content. Two successful responses remain inconclusive; this
module does not establish authentication bypass or authorization correctness.
Redirected exchanges are always inconclusive, including anonymous denial followed
by authenticated success. Modules receive a redirect boolean without redirect
locations or URLs. Required authentication is pinned separately from selection
limits. Missing historical pins compare as false while current declaration
validation continues. Existing authentication references cannot authorize a newly
required prerequisite in a legacy plan.
Both exchanges and redirect hops retain durable admission, fencing, cancellation,
scope, TLS, and credential isolation policies. See the
[comparison guide](AUTHENTICATION_ACCESS_COMPARISON.md).

## 7. Evidence and redaction

Sanitize before persistence:
- Authorization headers.
- Cookies and Set-Cookie.
- Known API-key headers.
- Common token/password/secret fields.
- Configurable sensitive headers and JSON paths.
- Common secret patterns.

Retain only what is needed to support the finding. Prefer field names, types, and redacted excerpts over actual personal data.

Controls:
- Redaction enabled by default.
- No report option may reveal stored authentication credentials.
- Bounded request/response capture.
- Content-addressed SHA-256 storage over sanitized bytes.
- Restrictive filesystem permissions.
- Safe filenames derived from hashes, never user input.
- Reference-aware deletion.
- HTML escaping for all untrusted content.
- Avoid logging raw response bodies by default.

Regex-based secret detection is imperfect. Document this limitation and allow users to define additional redaction rules.

## 8. Database and project isolation

- Use parameterized SQL through SQLAlchemy.
- Enforce project/target ownership with foreign keys and composite constraints.
- Do not trust CLI-supplied project IDs without validating ownership.
- Use transactions for multi-record updates.
- Use restrictive deletion behavior for history.
- Avoid leaking one target's auth profile into another target's scan context.

- Validate a saved project UUID against the current database before use. It must identify an active project. Explicit `--project` can select archived data for inspection. Archived projects and targets block scope changes and produce denied scope decisions.

## 9. Logging and audit

- Structured logs.
- Central secret-filtering layer.
- No credential values, raw tokens, or unredacted sensitive bodies in logs.
- Audit target scope changes, auth-profile lifecycle, approvals, scan lifecycle, and finding updates.
- Audit actor is local process/user metadata, not strong non-repudiation.
- Audit records must not contain secrets.

Catalog audit events record action names, resource UUIDs, a local UID, and timestamps. URLs, rule patterns, names, descriptions, and configuration values stay out of the event payload. Preview omits query contents from terminal output. Permanent deletion preserves audit events and requires the exact reviewed resource UUID.

OpenAPI import reads one bounded regular local file and uses safe YAML construction. Only references inside the loaded document can be followed. The inventory records a structural projection and omits security schemes, request and response examples, parameter defaults, and server URLs. Audit events record resource UUIDs and action names, without document or review contents. Endpoint and source foreign keys enforce ownership across the selected project and target.

## 10. Security testing requirements

Automated regression tests must cover:
- Hostname suffix confusion.
- Userinfo and malformed URL parsing.
- Redirect to out-of-scope host.
- Redirect to prohibited IP.
- IPv4 and IPv6 special ranges.
- DNS changes/rebinding scenarios.
- Credential forwarding across origins.
- TLS verification behavior.
- Request/response size limits.
- Request budget and cancellation.
- Secret leakage to logs, tracebacks, terminal, JSON, HTML, and evidence.
- AES-GCM tampering and wrong associated data.
- Missing encryption key behavior.
- Cross-project and cross-target foreign-key violations.
- Unauthorized active scan and unapproved endpoint rejection.
- Scan resume after scope/configuration changes.

Use controlled local test servers only.

## 11. Limitations to state honestly

- APIMAP cannot prove a user has legal authorization.
- APIMAP cannot guarantee complete API discovery.
- Redaction cannot guarantee detection of every secret or personal-data format.
- A local master key does not protect against a fully compromised user account or root.
- Absence of a finding does not prove an endpoint is secure.
- A finding marked not observed in a later scan does not by itself prove remediation.

## Passive resource inspection

Milestone 5 routes every request through the existing transport, with fresh target scope and lifecycle. It never changes network exceptions. Only registered root, well-known robots/sitemap, declared sitemaps, and root-referenced scripts are fetched. Candidate queries are removed and credentials rejected. Unknown methods remain candidates. Known-method endpoints require scope validation and enter pending review.

See the [passive discovery guide](PASSIVE_DISCOVERY.md).

## Controlled GET workflows

Crawling and GET validation require explicit selection and existing discovery authorization. The application constrains every hop to the original origin in addition to current target scope. Form actions are retained as candidates and excluded from automatic validation. Discovery uses the unauthenticated transport path, and validation stores status and safe metadata only.

See the [controlled crawling guide](CONTROLLED_CRAWLING.md).

## Assessment execution controls

M8B treats scan creation acknowledgment as a grant valid for 24 hours from creation.
A separate execution record permits revocation without rewriting historical data.
Current project lifecycle, target scope, endpoint approval and ownership, selected
authentication references, and exact registered module versions are revalidated
before execution and resume, at task admission, and before each HTTP hop.
Scope changes require a new scan. CLI execution requires explicit authorization.
The local actor and acknowledgment establish user intent within the existing
single-user model.

Durable leases fence execution writes. Heartbeat or lease failure stops execution.
HTTP admission atomically reserves scan and task allowance, and checks persisted
cancellation and authorization. Credentials are privately attached through the
established authenticated GET path. Modules receive only selected references.
Admission and network activity cannot be one atomic database transaction.
A policy change or cancellation after admission cannot retract an in-flight request.
See the [execution limitations](ASSESSMENT_FRAMEWORK.md#execution-and-recovery).

## HTTP method and response-header inspection

M9A sends only GET and OPTIONS using the existing assessment HTTP boundary.
OPTIONS uses the same redirect admission, DNS and IP validation, TLS, concurrency,
pacing, cancellation, and durable budgets. Credentials attach only through
explicit authenticated transport calls. The built-in inspection module declares
anonymous HTTP capabilities and never selects an authentication reference.

The module inspects Allow, Strict-Transport-Security, Content-Security-Policy,
X-Content-Type-Options, Referrer-Policy, and Permissions-Policy. Raw values are
bounded, excluded from response representations, and omitted from persistence.
Results carry fixed diagnostic and remediation text and standardized method names.
Potentially risky advertisements stay inconclusive. Configuration findings use
low severity and medium confidence. HTTP HSTS absence, non-document browser
policies, and browser-default behavior receive context-aware interpretations.
See the [interpretation limits](HTTP_CONFIGURATION_ASSESSMENT.md).
