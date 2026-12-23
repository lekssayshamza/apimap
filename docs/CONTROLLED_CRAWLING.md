# Controlled crawling and GET observations

Crawling and validation are explicit options on the existing discovery run. The default run retains passive root, robots, sitemap, and root-referenced JavaScript inspection.

```sh
apimap discover run --target production-api --crawl --confirm-authorized
apimap discover run --target production-api --crawl --validate-get \
  --max-depth 2 --max-pages 25 --max-assets 10 --max-resources 40 \
  --confirm-authorized --format json
apimap discover show RUN_UUID
apimap discover candidates RUN_UUID
```

The same options are available as `--method crawl` and `--method validate`. When methods are selected explicitly, include `--method javascript` for asset inspection. Global project selection follows the existing workspace conventions.

## Traversal and extraction

The crawler inspects root HTML first, then traverses eligible anchor links breadth-first in document order. Navigation links schedule pages, while existing API-looking link classification determines candidate creation. Ordinary pages remain navigation. Page identity drops fragments and query strings for cycle detection. The first encountered request keeps its query for retrieval, while all stored URLs omit queries and fragments. Page aliases may consume another request through redirects, subject to the same budgets.

Depth defaults to two, counting the root as zero, and permits zero through five. The page allowance defaults to 25 and permits one through 100, including the root. A page is counted when admitted to the queue, including a subsequently blocked page. Asset count defaults to ten and permits zero through 20. All resources and validation attempts share the existing default 15-request budget, configurable up to 50. Redirects consume the transport budget too. These limits constrain each other, so page or asset allowances can remain unused when the shared budget is exhausted.

New workflows restrict every initial request and redirect to the registered origin's scheme, hostname, and effective port. This boundary is stricter than subdomain inclusion. Existing passive-only subdomain inspection retains its policy. Current exclusions, project and target lifecycle, network exceptions, DNS address validation, TLS verification, and proxy isolation are still enforced by the existing transport.

Standard-library HTML parsing tolerates incomplete markup. Forms retain the declared method, with missing or empty methods defaulting to GET. Unsupported methods remain unknown. Form fields and values are ignored. Form actions remain unvalidated, including a matching candidate also found in JavaScript. Known form action paths are excluded from the page queue. An action discovered only after a prior request cannot retroactively prevent that request.

Script assets must be referenced by inspected pages and pass the same origin and scope policy. Static extraction retains its conservative literal matching. Dynamic concatenations, template evaluation, browser behavior, inline JavaScript execution, and source maps remain outside this implementation. Long lines and complex runtime expressions may yield no candidates.

## Validation and persistence

Only concrete GET candidates can receive an automatic observation. Validation uses the normalized query-free candidate URL, so query-dependent behavior may differ from the original reference. Unknown methods and non-GET candidates remain unvalidated. Each eligible GET receives its own validation request even if crawling already fetched the URL. The shared request and response-byte budgets still apply. Observation data contains an outcome, HTTP status, normalized content type, and a sanitized transport error identifier. `budget_limited` has reason `request_budget` or `byte_budget`. `transport_error` identifies a failed attempted exchange, and `http_response` records an HTTP observation. Older stored `not_observed` values remain readable. Non-GET and form exclusions count as skipped. Budget-limited candidates also count as skipped. HTTP observations count as resources, and transport failures count as errors. Mixed HTTP observations and errors or budget omissions produce PARTIAL, errors without HTTP observations produce FAILED, HTTP observations without eligible omissions produce COMPLETED, and an entirely skipped method produces SKIPPED. HTTP 2xx, 401, 403, 404, 405, 429, and 5xx responses are observations and establish no security conclusion. An observation never changes approval or user review notes.

Crawling and validation use ordinary unauthenticated transport calls. Request bodies, credentials, and cookie storage are absent. The crawler can receive a GET endpoint that has server-side effects, and configured authorization remains the user's responsibility.

The existing candidate JSON stores the optional validation projection. No schema migration is needed. Progress checkpoints reconcile changed candidates by run, canonical URL, and nullable method while preserving UUIDs, first-seen timestamps, and all source records. The application keeps the last committed immutable snapshots and sends only changes. Unchanged records retain their last-seen timestamps and cause no candidate update. New source or validation evidence advances last-seen. Resource inspections and attempted validations checkpoint progress, with a final counter checkpoint covering trailing skips. Each update locks the run and requires RUNNING. Starting requires PENDING, and finalization also requires RUNNING. Terminal lifecycle states reject late progress and completion. Endpoint promotion occurs transactionally at successful completion under the existing root-host and scope restrictions. A run with recoverable failures commits PARTIAL results. Cancellation and lifecycle failures retain committed progress and finalize CANCELLED or FAILED where the database remains available. A hard process kill or database failure can leave a RUNNING row.

Response bodies and arbitrary headers stay outside persistence. Discovery configures an explicit cumulative body allowance on the existing transport. Streaming reads consume at most the remaining allowance, including bytes from incomplete or failed exchanges. Declared oversized responses are rejected before body reads. Streaming overflow discards the partial body and limits the run. Per-response limits continue to apply, compression remains disabled, and non-identity encodings are rejected. A cumulative allowance serializes competing calls on that transport instance to prevent overspending. An unknown-length body exactly at a limit can be conservatively rejected if end-of-body has not arrived. This bounds consumed and accepted response-body bytes. TLS records, HTTP headers, kernel buffers, and bytes already received or in flight below the HTTP reader are outside application control and accounting. Parsing deadlines remain cooperative. HTML base tags and full JavaScript semantics are unsupported. Network routing, TLS trust roots, and changes after a request is admitted retain the limitations described in the [transport guide](HTTP_TRANSPORT.md).
