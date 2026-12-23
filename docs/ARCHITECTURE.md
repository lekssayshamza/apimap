# Software Architecture

## 1. Architectural style

APIMAP v1 uses a modular monolith: one Python application, one CLI, one PostgreSQL database, and clearly separated internal components.

Do not introduce microservices, message brokers, distributed workers, or a web backend in v1.

## 2. Layers

### CLI layer
Responsibilities:
- Typer command parsing and validation.
- Rich terminal presentation.
- Interactive prompts.
- JSON/table output.
- Mapping application errors to exit codes.

Must not:
- Implement discovery algorithms.
- Execute SQL directly.
- Implement vulnerability checks.
- Make outbound HTTP requests directly.

### Application layer
Coordinates use cases:
- Project and target management.
- Scope configuration.
- Authentication profile lifecycle.
- Discovery orchestration.
- OpenAPI import.
- Endpoint review and approval.
- Scan orchestration and resume.
- Finding management.
- Report generation.
- Backup and restore workflows.

### Domain layer
Contains core concepts and rules:
- Project, Target, ScopeRule.
- Endpoint, EndpointObservation, Discovery.
- AuthenticationProfile, AssessmentProfile.
- Scan, ScanTask, CheckExecution.
- Finding, FindingObservation, EvidenceReference.
- Report.

Domain objects must not depend on Typer, Rich, HTTP clients, SQLAlchemy sessions, or filesystem paths.

### Infrastructure layer
Implements:
- SQLAlchemy persistence and repositories.
- aiohttp transport and safe request execution.
- Scope and destination validation.
- Credential encryption/key storage.
- Evidence object storage.
- Configuration and logging.
- HTML/JSON rendering.

## 3. Suggested package layout

Create components incrementally; do not create a forest of empty files.

```text
src/apimap/
  main.py
  cli/
    app.py
    commands/
    output.py
    dependencies.py
  domain/
    projects/
    targets/
    endpoints/
    discoveries/
    authentication/
    assessments/
    findings/
    reports/
  application/
    projects/
    targets/
    discovery/
    imports/
    authentication/
    assessments/
    findings/
    reporting/
  discovery/
    interfaces.py
    orchestrator.py
    adapters/
      crawler/
      javascript/
      metadata/
      openapi/
      manual/
  assessment/
    interfaces.py
    orchestrator.py
    registry.py
    modules/
      authentication/
      authorization/
      misconfiguration/
      http_methods/
      rate_limiting/
      injection/
      data_exposure/
  infrastructure/
    database/
      models/
      repositories/
      session.py
    http/
    scope/
    cryptography/
    evidence/
    configuration/
    logging/
  reporting/
    templates/
    renderers/
  shared/
    exceptions.py
    enums.py
    types.py
```

## 4. Dependency rules

1. CLI depends on application services and presentation helpers.
2. Application depends on domain types and abstract ports/interfaces.
3. Domain depends only on the standard library or carefully selected domain-safe utilities.
4. Infrastructure implements application/domain ports.
5. Discovery adapters use the shared HTTP execution interface.
6. Assessment modules use the shared HTTP execution interface and assessment context.
7. Assessment modules do not import database repositories or SQLAlchemy sessions.
8. Domain code does not import CLI, HTTP clients, SQLAlchemy, Rich, or Typer.
9. All network destinations pass through centralized scope enforcement.
10. Evidence is sanitized before it reaches persistent storage.

Use dependency injection at application boundaries. Avoid a global service locator and avoid passing a database session through every module.

The Milestone 2 catalog uses `application.catalog` to coordinate operations, immutable snapshots in `domain.catalog` and `domain.scope`, and an `infrastructure.database` repository to hide SQLAlchemy session and ORM details. `domain.urls` normalizes input using the standard library and IDNA support. Scope preview consumes the same pure evaluator future transport code can call with a policy snapshot. The evaluator accepts URLs as data and opens no network connections. [ADR 0003](adr/0003-catalog-scope.md)

The inventory adds endpoint identity and template-aware scope checks in `domain.endpoints`. `infrastructure.openapi_document` loads a bounded local document and resolves internal JSON Pointers. `infrastructure.openapi` projects the supported operation fields into registrations. The application inventory service extracts operations before opening the write transaction. The SQLAlchemy inventory repository batches endpoint and provenance writes and uses the catalog's project lock, workspace selection, and audit transaction. Manual registration and OpenAPI import feed the same endpoint identity and storage path. [Inventory guide](ENDPOINT_INVENTORY.md)

## 5. Discovery adapter contract

Each built-in adapter declares:
- Stable adapter identifier and version.
- Description.
- Supported discovery modes.
- Required capabilities/configuration.
- Execution method accepting a bounded discovery context.
- Structured candidate results and diagnostics.

Adapters produce candidate endpoint observations, not database records. The discovery application service normalizes, deduplicates, validates, applies approval policy, and persists results.

The shared endpoint representation should capture:
- HTTP method.
- Canonical path.
- Parameter definitions and locations.
- Content types when known.
- Source/provenance.
- Confidence and validation state.
- Observation timestamp.
- Relevant schema metadata where available.

Do not let adapter-specific fields leak into the canonical model without an explicit extension strategy.

## 6. Assessment module contract

Built-in modules are registered through a controlled registry. No arbitrary third-party plugin loading in v1.

Each module declares:
- Unique identifier and version.
- Description.
- Supported modes.
- Risk classification.
- Required capabilities/prerequisites.
- Typed configuration schema.
- Execution method.

Execution receives an immutable or controlled assessment context:
- Target and effective scope.
- Approved endpoint snapshot.
- Selected auth-profile handles, not plaintext credentials in configuration.
- Scan configuration.
- Shared safe HTTP client interface.
- Request budget.
- Cancellation signal.
- Evidence/result collector.

Modules return structured check outcomes. They do not write to PostgreSQL, write evidence files directly, or bypass the HTTP execution engine.

Possible check outcomes:
- passed
- finding
- inconclusive
- skipped
- error

A check outcome must include a reason and references to evidence where applicable. Finding severity and confidence are separate dimensions.

## 7. HTTP execution service

Milestone 4 implements explicit GET in `infrastructure.http_transport.HTTPTransport`. Its caller supplies project and target UUIDs together with one URL. `Catalog.transport_scope` reads a fresh policy snapshot for the workspace-selected project or its explicit override. The transport releases that database transaction before network I/O and has no database or inventory dependency. A pure scope decision and direct-connection IP policy gate each hop. The resolver returns the validated socket addresses to aiohttp while the URL hostname remains available for TLS. See the [transport guide](HTTP_TRANSPORT.md) and [ADR 0005](adr/0005-http-transport.md).

The shared service is the boundary for future execution workflows. Its responsibilities include:
- Validates URL and scope.
- Validates redirect destinations.
- Enforces DNS/IP destination policy at connection time.
- Applies timeout, response-size, request-size, concurrency, rate, and request-budget limits.
- Handles TLS verification securely.
- Prevents unsafe credential forwarding.
- Produces structured request/response metadata.
- Sends evidence through the redaction pipeline.

Discovery and assessment code must not instantiate independent unrestricted HTTP clients.

## 8. Scan orchestration

The scan orchestrator:
1. Loads target, effective scope, approved endpoint snapshot, profile, and auth references.
2. Creates a scan record and configuration snapshot.
3. Creates deterministic scan tasks/check work units.
4. Schedules bounded asynchronous execution.
5. Persists task/check transitions and results incrementally.
6. Handles cancellation and interruption.
7. Reconciles unfinished work on resume.
8. Revalidates active-scan authorization and current scope before resuming.
9. Finalizes statistics and status.

Use `asyncio` for network-bound concurrency. Do not make all code async without reason. Parsing, normalization, and rendering may remain synchronous.

Resume must use stable task identities and idempotent persistence. A completed task is not re-run unless the user starts a new scan or explicitly requests a supported retry operation.

## 9. Persistence

Use SQLAlchemy 2.x and Alembic. Separate:
- ORM models.
- Repositories.
- Domain types.
- Application services.

Repositories should expose use-case-oriented methods rather than generic query builders everywhere. Use explicit transaction boundaries for multi-record operations.

Catalog mutations lock their project while checking lifecycle state, writing related rows, and recording audit events. Scope snapshots use a shared project lock so roots and rules are read together. Edit and deletion confirmations run outside write transactions. The confirming write rechecks the reviewed target state or deletion counts. The current project UUID lives in private workspace configuration and is validated against PostgreSQL when a command uses it.

The inventory enforces project and target ownership through composite foreign keys on endpoints and their sources. Import and endpoint review use separate workflows. Review evaluates current target scope under the same project lock as scope edits, and import leaves review decisions intact. Future HTTP execution must evaluate the concrete URL again at request time.

## 10. Reporting

Report generation reads persisted scan/finding data and sanitized evidence references. It must not make network requests.

HTML templates must escape untrusted target content, endpoint paths, response excerpts, and finding text to prevent stored XSS in generated reports.

JSON output must have a documented, versioned schema.

## 11. Testing architecture

- Unit: domain rules, canonicalization, parsers, fingerprinting, redaction.
- Integration: PostgreSQL repositories, migrations, encryption, evidence storage, HTTP transport.
- Security: scope bypass, redirect, DNS/IP, credential leakage, redaction, authorization and project isolation.
- End-to-end: complete local workflow against controlled test services.

Use local controlled HTTP test servers and isolated PostgreSQL databases. Automated tests must not target external systems.

## 12. Technology baseline

- Python: supported stable version selected after compatibility tests on the development environment.
- Typer and Rich: CLI.
- Pydantic: input/configuration schemas and serialization.
- aiohttp and yarl: resolver-aware HTTP transport and encoded URL construction.
- asyncio: bounded network concurrency.
- SQLAlchemy 2.x and Alembic: persistence/migrations.
- PostgreSQL: structured data.
- cryptography: authenticated encryption.
- Jinja2: HTML reports.
- pytest, pytest-cov, Ruff, mypy, Bandit, pip-audit.
- Docker Compose: optional managed local PostgreSQL.

Pin or constrain dependencies deliberately. Do not blindly select newest versions without compatibility testing.

## Passive discovery

Milestone 5 uses discovery.engine and discovery.inspection with domain discovery records and an injected fetch callback. application.discovery adapts the existing HTTPTransport and coordinates short database transactions. Inspectors have no client or persistence dependency.

See the [passive discovery guide](PASSIVE_DISCOVERY.md).

## Authentication profiles

The authentication application service resolves ownership and lifecycle through the
catalog, validates inventory approval, and calls the explicit authenticated GET path.
Profile metadata and encrypted credential records use separate tables and the existing
invocation-scoped transactions. The infrastructure credential module owns key I/O and
AES-GCM operations. The authentication domain validates data before encryption and after
decryption. The CLI owns masked input and status presentation.
See the [authentication guide](AUTHENTICATION.md).

## Controlled crawling

The existing discovery engine owns bounded breadth-first queues, candidate merging, and validation eligibility. The application supplies the existing secure transport and a checkpoint callback. New workflows restrict every hop to the registered origin. Checkpoints reuse the discovery repository and existing candidate identity.

See the [controlled crawling guide](CONTROLLED_CRAWLING.md).
