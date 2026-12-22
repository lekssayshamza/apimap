# ADR 0006 — Bounded passive discovery

Status: Accepted

The requested Milestone 5 brings passive resource inspection ahead of credential management. The roadmap retains credential work as deferred and limits this implementation to root HTML, robots, sitemaps, and explicitly referenced JavaScript.

Discovery inspectors and orchestration consume a fetch callback and domain records. The application adapts the existing secure transport and owns persistence. Default resource paths are limited to robots.txt and sitemap.xml. JavaScript requires a root-page script reference. All references undergo normalization and query removal.

Runs own candidates with nullable methods and typed source projections in JSONB. This accommodates unknown-method hints while the existing endpoint inventory keeps its required-method identity. Composite foreign keys enforce project and target consistency. Candidate observations deduplicate within a run. Endpoint source fingerprints persist across runs. Application writes use the catalog project lock and existing inventory reconciliation so discovery preserves review decisions.

Runs commit their lifecycle before resource inspection, and completion commits candidates and endpoint registrations together. Cancellation finalizes where possible. Abrupt process termination requires later inspection and has no recovery automation in this milestone. JSON metadata keeps the small source projection alongside each candidate, avoiding an additional generic event or plugin framework.

See the [discovery guide](../PASSIVE_DISCOVERY.md) for limits, confidence, and failure behavior.
