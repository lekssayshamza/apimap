# APIMAP Implementation Roadmap

## Delivery strategy

Build APIMAP as a sequence of cohesive, testable milestones. Each milestone must leave the repository in a working state. Do not ask Codex to implement the entire application in one task.

For each milestone:
1. Review the relevant specification.
2. Agree on design details and acceptance criteria.
3. Give Codex one bounded, substantial implementation task.
4. Run tests and inspect the diff.
5. Review security implications.
6. Update documentation and ADRs.
7. Only then proceed.

## Milestone 0 — Repository and engineering foundation

Deliverables:
- `pyproject.toml`, package layout, CLI entry point.
- Ruff, mypy, pytest, coverage configuration.
- GitHub Actions CI.
- Logging baseline with secret-safe filters.
- Contribution guide and initial architecture decision records.

Acceptance:
- Installable editable package.
- `apimap --help` and `apimap version` work.
- CI runs lint, type checks, and tests.
- No unnecessary empty modules.

## Milestone 1 — Workspace and PostgreSQL infrastructure

Deliverables:
- XDG workspace, typed configuration, and safe first-run permissions.
- `apimap init`, read-only `doctor`, and PostgreSQL lifecycle commands.
- SQLAlchemy async sessions, the Alembic baseline, and managed Compose or external PostgreSQL.

Acceptance:
- Initialization is repeatable and preserves existing settings.
- Installed distributions include Compose and Alembic resources.
- Managed database commands only control the selected workspace deployment.
- PostgreSQL tests pass against isolated services.

## Milestone 2 — Projects, targets, and scope management

Deliverables:
- Persistent project and target management with a workspace-local current project.
- Scope rules, offline URL normalization and evaluation, and subdomain opt-in.
- Archive, UUID-confirmed permanent deletion, and focused audit events.

Acceptance:
- Composite foreign keys prevent cross-project scope associations.
- Hosts and paths use boundary-aware rules, exclusions always win, and subdomains begin disabled.
- Scope preview is independent of DNS, HTTP, and connection-time controls.
- Installed Alembic migrations upgrade both fresh databases and the Milestone 1 baseline.

The milestone numbering reflects the implemented PostgreSQL foundation in Milestone 1 and catalog and scope workflows in Milestone 2. [Milestone 1 ADR](adr/0002-workspace-postgresql.md) · [Milestone 2 ADR](adr/0003-catalog-scope.md)

## Milestone 3 — Endpoint inventory and OpenAPI import

Status: Complete.

Deliverables:
- Persistent endpoint and source records with composite project/target ownership.
- Shared normalized identity for manual registration and local OpenAPI 3.0 and 3.1 imports.
- Pending, approved, and rejected review states with offline scope checks and audit events.
- Inventory listing, filtering, inspection, and JSON export.

Acceptance:
- One endpoint per normalized route and target, with distinct source records and repeatable imports.
- Local JSON/YAML loading with bounded input and in-document references only.
- Review decisions survive re-import and new approvals always recheck current scope.
- Installed Alembic migrations upgrade the Milestone 2 schema.

[Inventory guide](ENDPOINT_INVENTORY.md) · [Milestone 3 ADR](adr/0004-endpoint-inventory.md)

## Milestone 4 — Secure HTTP transport

Implemented:
- Standalone aiohttp transport for explicit GET requests with per-hop scope checks and connector-level destination validation.
- Restrictive, audited private-network and loopback target settings.
- Manual redirects, strict TLS, request and response limits, cancellation, and structured results.
- Controlled loopback HTTP and HTTPS tests exercising actual connections, address changes, and policy enforcement.

Discovery and assessment retain their own implementation and security review gates. [Transport guide](HTTP_TRANSPORT.md) · [Milestone 4 ADR](adr/0005-http-transport.md)

## Milestone 5 — Passive API discovery

Implemented bounded root HTML, robots, sitemap, and explicitly referenced JavaScript inspection.
Discovery runs and candidates persist with method outcomes and source attribution.
Known-method candidates integrate with pending endpoint inventory while preserving reviews.
See [the discovery guide](PASSIVE_DISCOVERY.md) and [ADR 0006](adr/0006-passive-discovery.md).

## Milestone 6 — Authentication profiles and secure credential management

Implements target-owned profiles, masked credential entry, AES-GCM persistence, private
workspace key provisioning, read-only diagnostics, and a controlled authenticated GET
against an approved endpoint. Key rotation and backup and restore tooling remain deferred.
See the [authentication guide](AUTHENTICATION.md).

## Deferred — Further discovery adapters

Implement in bounded sub-milestones:
- Public metadata, robots, sitemap, and root-referenced JavaScript shipped in Milestone 5.
- OpenAPI/Swagger discovery adapter.
- Bounded crawler.
- JavaScript bundle analyzer.

Acceptance:
- Each adapter uses shared HTTP execution.
- All candidates are normalized.
- Request budgets and scope apply.
- Discovery provenance and confidence are recorded.
- Tests use controlled local sites.

Do not claim complete API discovery.

## Milestone 7 — Controlled crawling and endpoint validation

Implements opt-in bounded breadth-first HTML traversal, form metadata, page-referenced
JavaScript inspection, and unauthenticated concrete GET observations. Progress uses
existing discovery persistence. Validation leaves endpoint approval untouched.
See the [controlled crawling guide](CONTROLLED_CRAWLING.md).

## Milestone 8A — Assessment framework and persistence foundation (complete)

- Static module registration, typed configuration, declared check keys, and a
  capability-based execution context contract.
- Immutable `safe`, `standard`, and `thorough` presets, plus project-owned
  custom profile operations. Built-in module selections remain empty.
- Immutable scan snapshots, scan and task lifecycle rules, stable task and check
  identities, and PostgreSQL persistence through revision `0007_assessment`.

See the [assessment framework guide](ASSESSMENT_FRAMEWORK.md).

## Milestone 8B — Scan execution and lifecycle orchestration (complete)

- Foreground execution with bounded asyncio workers and PostgreSQL execution leases.
- Exact module resolution, current authorization and scope validation, and controlled HTTP.
- Durable scan and task request budgets, cooperative cancellation, and explicit recovery.
- Resume preserves completed tasks and check observations and bounds attempts at 16.
- CLI start, status, cancel, resume, and authorization revocation operations.
- Verified cancellation and revocation retain their causes when workers observe
  heartbeat failure first. Lease loss and database failure preserve recoverable
  state, and observed heartbeat failures roll back staged task completion.

See the [execution lifecycle](ASSESSMENT_FRAMEWORK.md#execution-and-recovery).

## Milestone 9A — HTTP Methods and Security Headers (complete)

- Built-in endpoint-level module with stable method and header check keys.
- Bounded GET and OPTIONS through the existing transport and durable admission.
- Approved GET endpoint selection, context-aware policy interpretation, and fixed
  safe explanations and remediation.
- Unit, transport, and PostgreSQL tests cover actual executor integration and recovery.
- Accuracy corrections preserve known Allow methods while treating unsupported
  tokens as inconclusive, require unquoted decimal HSTS max-age, and distinguish
  broad script schemes from directive overrides and context-dependent CSP policies.
- CSP strict-dynamic no longer masks broad effective script schemes without a
  nonce/hash trust root. Directive precedence and separate script contexts are verified.
- Revision 0010_http_accuracy extends the fixed diagnostic vocabulary while
  preserving revision 0009 and existing observations. Upgrade and guarded
  downgrade behavior are verified against PostgreSQL.

See the [module guide](HTTP_CONFIGURATION_ASSESSMENT.md).

## Milestone 9B — Authentication Access Comparison (complete)

- Built-in active, low-risk endpoint module using anonymous GET followed by GET
  with exactly one explicitly selected authentication profile.
- Declaration-level authentication limits are validated before scan creation and
  pinned for execution and resume; existing modules retain their selection behavior.
- Conservative status-only comparisons produce passed or inconclusive outcomes,
  with no findings or claims of authorization correctness.
- Revision `0011_authentication_comparison` adds bounded authenticated status and
  fixed diagnostics, preserves M9A results, and guards downgrade against evidence loss.
- Unit and PostgreSQL tests verify credential isolation, redirects, budgets,
  cancellation, revocation, fencing, recovery, and completed-check preservation.
- Verified review corrections make any redirected comparison inconclusive using
  URL-free boolean metadata and retain both final statuses. Revision
  `0012_authentication_redirects` adds the fixed diagnostic with guarded downgrade.
- Snapshots pin the capability-derived authentication prerequisite independently
  of selection limits. New pins detect declaration changes; historical missing
  pins compare as false while live declaration validation continues. Authentication
  IDs cannot authorize a newly required prerequisite; stored snapshots remain unchanged.

See the [comparison guide](AUTHENTICATION_ACCESS_COMPARISON.md).

## Deferred — Initial assessment modules

Implement one module at a time behind the stable module contract:
1. Further security misconfiguration checks.
2. Authentication enforcement.
3. Sensitive data exposure heuristics.
4. Rate limiting.
5. Controlled injection probes.
6. Authorization checks only where test identities and safe test cases are configured.

Acceptance:
- Each module has positive, negative, and inconclusive tests.
- No finding is based only on a generic status code.
- Probe safety and request budgets are tested.
- Prerequisite failures are reported as skipped/inconclusive, not false passes.

## Milestone 9 — Findings, observations, and evidence

Deliverables:
- Finding fingerprint versioning.
- Logical findings and per-scan observations.
- Finding status history and notes.
- Redaction pipeline.
- Content-addressed evidence storage.
- Retention and reference-aware deletion.

Acceptance:
- Recurring findings map correctly.
- Similar but distinct findings are not merged.
- Evidence is sanitized before storage.
- Hash verification works.
- Deleting one scan preserves evidence referenced elsewhere.

## Milestone 10 — Reproducible assessment workflows and result review

- M10A implemented reproducible plan resolution, immutable V2 snapshots,
  explicit CLI review and acceptance, and runtime revalidation.
- M10B adds the offline module catalog and project-owned assessment profile CLI,
  with validated definition files, revision-checked replacement and deletion,
  and preservation of historical assessment snapshots.

### Follow-on reporting and comparisons

Deliverables:
- HTML report templates.
- Versioned JSON report schema.
- Single-scan and combined reports.
- Historical comparison labels.
- Report metadata/history.

Acceptance:
- HTML escapes untrusted content.
- Reports never expose credentials.
- Combined report does not claim absence proves remediation.
- JSON schema tests and golden report tests pass.

## Milestone 11 — Hardening, packaging, and release candidate

Deliverables:
- Linux installation instructions.
- PyPI packaging readiness and GitHub release workflow.
- Shell completion.
- Backup/restore validation.
- Security regression suite.
- Performance/resource tests.
- Documentation and sample local lab.

Acceptance:
- Fresh-machine install tested on Kali/Ubuntu.
- Backup/restore verified.
- All acceptance criteria in PRD pass.
- Dependency and static security checks pass.
- Known limitations documented.
- No unresolved critical/high security defects.

## Codex task format

Every Codex milestone prompt should include:
- Context and relevant document paths.
- Exact deliverable.
- Explicit non-goals.
- Architectural constraints.
- Required tests.
- Acceptance criteria.
- Documentation updates.
- Instruction to inspect existing code before editing.
- Instruction not to silently change agreed architecture.
- Required final summary: files changed, design choices, tests run, results, limitations, and follow-up risks.
