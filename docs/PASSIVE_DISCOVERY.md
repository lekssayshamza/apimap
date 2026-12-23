# Passive API discovery

Milestone 5 adds resource inspection through the existing secure GET transport. Use an active project and target. Confirm authorization explicitly before an unattended run.

```sh
apimap db upgrade
apimap project use payments
apimap discover run --target production-api --confirm-authorized
apimap discover run --target production-api --method root --method javascript \
  --max-resources 10 --max-assets 3 --max-candidates 200 --confirm-authorized --format json
apimap discover list
apimap discover show RUN_UUID
apimap discover candidates RUN_UUID
apimap discover candidate CANDIDATE_UUID
```

Place the existing global `--project PROJECT` before `discover` to override workspace selection. Run output uses tables by default. JSON run output and inspection commands produce plain JSON. Partial runs exit with code 5, failed runs with code 1, and invalid input with code 2.

## Inspection methods

- `root` fetches the registered root and examines HTML anchors and link tags matching documentation or API path markers, and external script references.
- `robots` fetches the origin's literal `/robots.txt`, collecting sitemap declarations and API or documentation path hints. Directives provide discovery hints only.
- `sitemap` fetches the origin's `/sitemap.xml` and sitemap references supplied by robots. It retains location references as unknown-method candidates. Sitemap index locations remain candidates. They are not recursively requested.
- `javascript` fetches only scripts explicitly referenced by the root page. Selecting this method includes root inspection as a dependency. It recognizes literal fetch and Axios calls, nearby explicit method declarations, and API base assignments. Dynamic expressions, source maps, and lines longer than 16 KiB are skipped.

Calls with no reliably identified method remain unknown, including a bare `fetch('/api/users')`. An explicitly declared method such as `axios.post('/api/users')` can form an endpoint. Static matches have medium confidence for known methods and low confidence for hints. They can include false positives, such as examples in comments. Content is never executed. API documents and ordinary page links remain references.

## Architecture and persistence

Opt-in crawling and validation are documented in the [controlled crawling guide](CONTROLLED_CRAWLING.md).

The discovery package receives a fetch callback returning a bounded domain resource. It imports neither a database implementation nor an HTTP client. Inspectors return references, the engine normalizes and deduplicates them, and the application manages transport and transactional persistence.

Revision `0005_discovery` adds runs and candidates with composite project and target ownership. Candidate identity is canonical URL plus nullable method within a run, with null-aware uniqueness. Typed JSON metadata retains distinct source method, sanitized resource URL, and extraction technique. Multiple runs keep separate observations. Endpoint provenance uses the existing endpoint-source table with source type `passive` and a stable fingerprint, refreshing last-seen timestamps across runs.

Subdomains are excluded by default. Enabling subdomains lets discovery inspect those that pass current scope, including through redirects. Discovery persists subdomain candidates with their full normalized URLs. Only known-method candidates on the target root hostname that pass current endpoint scope enter the endpoint inventory. The inventory key is target, method, and path, so promoting subdomain routes would merge distinct hosts. Endpoint identity and reviews follow the existing inventory rules. Every newly created endpoint is pending. Discovery preserves user notes and existing decisions. Candidate review status remains pending in this milestone. Endpoint review commands handle promoted operations.

PENDING commits before execution, followed by RUNNING. Final inventory writes, candidates, counters, method outcomes, and COMPLETED, PARTIAL, or FAILED status commit together. Ordinary exceptions finalize FAILED and cancellation finalizes CANCELLED where PostgreSQL remains accessible. A hard process kill, machine failure, or unavailable database can leave RUNNING records. There is no resumability or automatic repair. Cancelled runs retain lifecycle history but discard uncommitted extracted candidates.

## Bounds and security

Default limits are 15 resource attempts, 10 script assets, 500 candidates, 256 KiB per response, 2 MiB of processed bytes, and a cooperative one-second parsing deadline per resource. CLI resource, candidate, and asset limits have hard bounds of 50, 2,000, and 20. The Python configuration also bounds response bytes to 1 MiB, total processed bytes to 8 MiB, and parsing time to three seconds. `max_total_bytes` is enforced by the transport's cumulative consumed-body allowance. Each streaming read is bounded by the remaining allowance, including partial bodies discarded on failure. Declared oversized bodies are rejected before reading. Headers, transport buffering, and bytes already in flight are outside this application byte counter. Transport request limits count redirects too.

Resources are inspected sequentially. The transport provides current scope, lifecycle, address policy, verified TLS, redirects, timeout, and pacing checks. Discovery applies its host restriction before every connection, including redirects authorized by broader target scope rules. Subdomains require the existing explicit target opt-in. Robots and sitemap locations outside a target's root path remain outside scope. Discovery never broadens that path automatically.

Resource requests preserve query strings. Persisted candidate, source, and provenance URLs omit queries and fragments. Run details and errors use counters and fixed messages. Credential-bearing references are rejected. Parsers store projected references rather than response bodies, arbitrary JavaScript values, or downloaded documents. Paths themselves can contain sensitive identifiers and should be treated accordingly. XML accepts UTF-8 and rejects DTD and entity declarations, excessive nesting, and oversized input. HTML is parsed as text. JavaScript extraction is bounded pattern matching.

These controls constrain resource inspection and do not establish that an endpoint exists or that a GET has no server-side effect. Approval and later HTTP execution must recheck current scope. Existing transport limitations concerning OS routing, DNS, trust roots, and in-flight policy changes still apply.
