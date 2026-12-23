# HTTP Methods and Security Headers

The built-in module `http-methods-security-headers`, version `1.0.0`, performs
endpoint-level response configuration inspection. It declares approved-endpoint
and safe-HTTP capabilities. It supports passive and active scan modes at low risk.
The static registry registers its implementation explicitly.

## Selection and requests

By default the module inspects every approved GET endpoint in the immutable scan
snapshot. Its optional `endpoints` setting is a tuple of at most 128 distinct UUIDs.
An empty tuple selects all approved GET endpoints. A nonempty tuple must be a
subset of the scan's approved GET endpoints. Invalid selections are rejected
before execution. Templates produce skipped checks because concrete expansion is
outside this module's contract.

A custom profile selects the module through `ModuleSelection`. For example,
construct `ModuleSelection(module_id="http-methods-security-headers")`, or pass
`configuration=(Setting(key="endpoints", value=(endpoint_uuid,)),)`.
The assessment application service creates and validates the custom profile,
and the existing `scan start --profile PROFILE_UUID` command executes it.
Built-in presets retain their existing empty selections, so enabling this module
is explicit.

Each endpoint task sends OPTIONS and GET sequentially. OPTIONS inspects Allow.
GET provides the five security-header checks. Both use the centralized transport,
existing scope and destination validation, verified TLS, original-origin
redirects, shared concurrency and pacing, durable per-hop budgets, cancellation,
and lease fencing. OPTIONS remains OPTIONS through permitted redirects, including
303. The module sends anonymous requests. It has no selected-authentication
capability and never attaches credentials implicitly. The transport's explicit
authenticated OPTIONS entry point retains the existing credential and redirect
protections for future authorized callers.

The module sends no PUT, DELETE, TRACE, CONNECT, PATCH, or POST probes. It cannot
establish whether an advertised method is executable. Allow is configuration
metadata. Missing, empty, malformed, unsupported, and potentially risky
advertisements have distinct diagnostics. Syntactically valid extension methods
such as X-CUSTOM and PROPFIND produce an unsupported-method diagnostic and an
inconclusive outcome. Known methods stay in the evidence tuple, while raw
extension tokens are omitted. Unknown methods receive no automatic danger
classification. 405 and 501 produce inconclusive OPTIONS observations. Other unsuccessful statuses also remain inconclusive.

## Stable checks

Each endpoint produces at most one observation for each check key.

| Check key | Interpretation |
| --- | --- |
| `http-methods` | Normalizes Allow tokens for review and records supported normalized method names. TRACE, CONNECT, PUT, and DELETE advertisements are inconclusive and recommend reviewing unnecessary methods. |
| `strict-transport-security` | Assesses HTTPS responses for a positive unquoted decimal max-age, recognizes includeSubDomains syntax, and detects disabled or malformed policies. |
| `content-security-policy` | Assesses HTML/XHTML documents for absence, malformed source expressions, broad script sources, and unsafe inline/eval allowances. |
| `x-content-type-options` | Checks that the value is nosniff on successful responses. |
| `referrer-policy` | Recognizes standard policy tokens and fallback lists. Reports unsafe-url as a configuration concern. |
| `permissions-policy` | Checks directive/allowlist syntax and leaves feature suitability inconclusive. |

HSTS on HTTP responses and IP-literal hosts is skipped. Positive ages are accepted without requiring
preload, includeSubDomains, or an arbitrary minimum duration. Quoted, signed,
fractional, missing, and duplicate max-age values are invalid. Zero disables
the host policy. Browser handling
has additional constraints outside this limited interpretation.
[HSTS reference](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Strict-Transport-Security)

CSP analysis applies to successful HTML/XHTML responses. The parser uses the first
duplicate directive, treats multiple policy headers as inconclusive, and leaves
policies without an effective script restriction for deeper analysis.
An effective http:, https:, or data: script-element source uses the
existing weak-CSP diagnostic and a low-severity configuration finding. Other
scheme sources remain inconclusive. A restrictive script-src-elem combined with
broader script-src or default-src fallback also remains inconclusive because
other script contexts need analysis. Explicit script-src takes precedence over
default-src for that fallback. An effective strict-dynamic policy with a
nonce/hash trust root remains inconclusive. Without that trust root,
strict-dynamic does not conceal explicitly broad sources. The trust root must
belong to the effective directive; it is not inherited from an overridden source list.
Recognized syntax is a limited passed observation. It does not establish
complete browser-policy correctness or resistance to injection.
[CSP reference](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy)

Referrer-Policy absence is inconclusive because browsers provide a default.
The last recognized comma-separated fallback token determines the inspected
policy. Other recognized policies are accepted without requiring a preferred
template.
[Referrer policy reference](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Referrer-Policy)

Permissions-Policy absence and syntactically recognized allowlists remain
inconclusive because feature requirements and browser defaults vary.
The parser recognizes a bounded subset of allowlist syntax and provides no
complete browser-feature analysis.
[Permissions policy reference](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Permissions-Policy)

## Results and recovery

Configuration findings use low severity and medium confidence. Observations have
fixed diagnostic text and fixed remediation guidance, plus HTTP status and a
bounded tuple of standardized advertised methods. These identify configuration
issues and provide no claim of confirmed exploitability. Non-finding outcomes
carry no severity or confidence.

Only Allow and the five requested headers reach the module, with a 16 KiB total
capture limit and existing per-field bounds. Raw header values stay in memory
and are excluded from response representations. Persisted results contain no
raw policies, CSP nonces, report URLs, cookies, credentials, or response bodies.
No configurable authentication or request-header values enter this module.

Transport failures produce error observations. Budget exhaustion produces skipped
observations. Policy rejection, lease loss, and cancellation retain the executor's
control-flow behavior. Recorded checks are skipped on resume. A saved OPTIONS
check therefore avoids repeating OPTIONS, while the five GET checks share one
GET exchange for whichever checks remain unfinished.

Revision `0009_http_headers` extends the existing bounded result constraint for
the fixed explanation and remediation vocabulary and standardized method tuple.
It creates no tables or columns. Downgrade refuses to remove results using the
extended vocabulary until those results are explicitly removed.


Revision `0010_http_accuracy` adds the fixed unsupported-method diagnostic to the
existing result CHECK. Revision `0009_http_headers` remains intact. The additive
migration preserves existing observations, and downgrade refuses to remove
observations using the new diagnostic. It adds no tables or columns.
