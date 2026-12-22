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

## Milestone 1 — Workspace, configuration, and initialization

Deliverables:
- Linux workspace paths.
- Typed configuration loading and precedence.
- `apimap init`, `doctor`, `config show/get/set`.
- Safe first-run behavior and filesystem permissions.

Acceptance:
- Fresh initialization works.
- Re-running init does not overwrite state.
- Doctor is read-only and gives actionable diagnostics.
- Configuration validation and precedence are tested.

## Milestone 2 — PostgreSQL and persistence foundation

Deliverables:
- Docker Compose PostgreSQL option.
- SQLAlchemy engine/session management.
- Alembic migrations.
- Project and target models/repositories.
- `db status/start/stop/upgrade`.
- Basic backup design spike.

Acceptance:
- Migrations create a clean database.
- Upgrade from previous migration works.
- Project/target relationships and ownership constraints are tested.
- Managed DB commands never control an external database.

## Milestone 3 — Projects, targets, and scope engine

Deliverables:
- Project/target CLI workflows.
- Scope rule model and effective-scope evaluator.
- URL/host/path canonicalization.
- Subdomain opt-in.
- Initial destination IP policy.

Acceptance:
- Host suffix confusion tests pass.
- Exclusions override inclusions.
- Subdomains are excluded by default.
- Scope preview matches actual policy decisions.
- Scope engine has no network side effects.

## Milestone 4 — Safe HTTP execution foundation

Deliverables:
- Shared HTTPX execution service.
- Timeout, TLS, redirect, size, concurrency, rate, and request-budget controls.
- Connection-time destination validation design and implementation.
- Structured request/response metadata.
- Cancellation.

Acceptance:
- Every outbound request passes policy enforcement.
- Redirects are revalidated per hop.
- Credentials are not forwarded across origins by default.
- DNS/IP security regression tests pass.
- No discovery or assessment code can bypass the service.

This milestone has a mandatory security review gate.

## Milestone 5 — Credential manager

Deliverables:
- Interactive auth profile creation/update/deletion.
- Auth profile persistence.
- AES-GCM envelope format and local key manager.
- Masked display and secret-safe logs.
- Key backup/recovery design.

Acceptance:
- Credentials are encrypted at rest.
- Tampering and context substitution fail.
- Missing key does not trigger silent regeneration.
- No secrets in terminal, logs, exception output, or DB plaintext fields.
- Linux permissions and symlink behavior tested.

## Milestone 6 — Endpoint inventory and OpenAPI import

Deliverables:
- Canonical endpoint domain model.
- Endpoint/source/observation persistence.
- Deduplication and provenance.
- Manual endpoint registration.
- OpenAPI YAML/JSON import and preview.
- Approval/rejection/exclusion workflow.

Acceptance:
- Same method/path from multiple sources maps to one endpoint.
- Provenance is retained.
- Invalid OpenAPI input fails safely.
- Imported server URLs do not expand target scope.
- Inventory filters and JSON export work.

## Milestone 7 — Discovery adapters

Implement in bounded sub-milestones:
- Public metadata/robots/sitemap adapter.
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

## Milestone 8 — Assessment framework and scan persistence

Deliverables:
- Assessment module interface and registry.
- Safe/standard/thorough profiles.
- Custom profiles.
- Scan, task, and check execution persistence.
- Async bounded scheduler.
- Pause/cancel/interruption/resume lifecycle.
- Active authorization confirmation.

Acceptance:
- Modules cannot access DB or bypass HTTP policy.
- Task identities are stable.
- Completed checks are not repeated on resume without explicit retry.
- Scope/authorization changes require revalidation.
- Cancellation and process interruption tests pass.

## Milestone 9 — Initial assessment modules

Implement one module at a time behind the stable module contract:
1. HTTP methods and basic security misconfiguration.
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

## Milestone 10 — Findings, observations, and evidence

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

## Milestone 11 — Reporting and comparisons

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

## Milestone 12 — Hardening, packaging, and release candidate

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
