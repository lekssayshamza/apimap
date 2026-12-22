# Product Requirements Document

## 1. Product overview

APIMAP (API Discovery & Security Assessment Framework) is a local-first, CLI-based framework for discovering APIs and performing controlled security assessments against explicitly authorized targets.

APIMAP combines API discovery, inventory management, authentication profiles, assessment execution, findings management, evidence collection, reporting, and historical comparison in one tool.

## 2. Product goals

1. Discover API endpoints from an authorized target using bounded techniques.
2. Import OpenAPI documents and register endpoints manually.
3. Normalize all endpoint sources into one inventory.
4. Allow users to review, approve, reject, and exclude endpoints.
5. Run passive and controlled active security assessments.
6. Support multiple authentication profiles per target.
7. Persist projects, targets, discoveries, scans, findings, and history.
8. Resume interrupted scans without needlessly repeating completed checks.
9. Generate HTML and JSON reports for individual and multiple scans.
10. Provide a polished, scriptable CLI suitable for Linux users.

## 3. Non-goals for v1

- Hosted multi-tenant SaaS service.
- Distributed scanning or remote worker fleet.
- Arbitrary third-party plugin execution.
- Automatic exploitation, destructive testing, or uncontrolled fuzzing.
- Guaranteed discovery of every API endpoint.
- Full OAuth authorization-server workflow coverage.
- Full browser automation or authenticated JavaScript application execution.
- Native Windows support as a release requirement.
- Replacing a full DAST platform or specialist API testing suite.

## 4. Primary users and use cases

Primary user: a security tester or developer conducting authorized API assessments from a local Linux workstation.

Core use cases:
- Create a project for an assessment.
- Register one or more targets.
- Configure scope and authentication.
- Discover API endpoints.
- Import an OpenAPI document.
- Review and approve the endpoint inventory.
- Run a passive or active assessment.
- Inspect and manage findings.
- Resume an interrupted scan.
- Generate and compare reports.
- Back up and restore local APIMAP data.

## 5. Product model

Hierarchy:

`Workspace -> Projects -> Targets -> Discoveries / Endpoints / Auth Profiles / Scans -> Findings / Observations / Evidence`

A project can contain multiple independent targets, such as production, staging, and development. Target-specific scope and credentials must not leak across targets.

The initial application is single-user and local-first. It does not require user accounts or a central server.

## 6. Functional requirements

### 6.1 Initialization and health
- `apimap init` provides an interactive first-run wizard.
- Initialization checks prerequisites, configures the workspace, initializes encryption material, checks PostgreSQL, and applies migrations.
- Existing configuration or data must never be silently overwritten.
- `apimap doctor` diagnoses configuration, database, migration, key, directory, and Docker status. Doctor is read-only.

### 6.2 Projects and targets
- Users can create, list, inspect, select, archive, and explicitly delete projects.
- A project can contain multiple targets.
- Targets have a base URL and explicit scope configuration.
- Subdomains are excluded by default.
- Users can opt into including subdomains when registering or editing a target.
- Target deletion defaults to archive; permanent deletion requires confirmation.

### 6.3 Scope
- Scope rules support allowed and excluded hosts and paths.
- Host matching must use canonical hostname parsing and label boundaries.
- Exclusions take precedence over inclusions.
- Redirect destinations are independently checked.
- Private, loopback, link-local, multicast, and other prohibited address ranges are blocked by default, subject to explicit internal-assessment scope configuration and policy.
- All network requests, including discovery requests and redirects, pass through the same enforcement boundary.

### 6.4 Discovery
- Discovery supports bounded passive and standard modes; an extended mode may be included only when its techniques and impact are documented.
- Candidate sources may include robots.txt, sitemap.xml, accessible documentation, exposed OpenAPI/Swagger documents, JavaScript bundles, and bounded crawling.
- Discovery must enforce scope, request budgets, concurrency, timeouts, and response limits.
- Each endpoint retains source provenance and confidence metadata.
- Duplicate observations merge into one canonical endpoint while preserving source records.
- Discovery never implies approval for active testing.
- `--auto-approve` may approve eligible in-scope endpoints that pass defined validation rules. It does not authorize active scanning.
- Discovery limitations must be communicated; protected, dynamic, and workflow-dependent endpoints may not be found.

### 6.5 Imports and manual endpoints
- Import OpenAPI documents from local YAML or JSON files.
- Validate documents and show an import preview.
- Normalize imported operations into the shared inventory.
- Support manual endpoint registration.
- Importing a document does not itself authorize active testing.

### 6.6 Endpoint inventory
- Endpoints are unique per target by canonical method and normalized path, with documented handling for templated paths and trailing slashes.
- Query parameter values are observations, not normally part of endpoint identity.
- Preserve parameter definitions, content types, source provenance, and historical observations.
- Support pending, approved, rejected, and excluded states.
- Active assessment requires approved endpoints.
- Passive assessment may inspect validated, in-scope endpoints without individual approval, according to the configured policy.

### 6.7 Authentication
- Multiple authentication profiles per target.
- Initial types: Bearer token, API key, Basic authentication, custom headers, and session cookie.
- Interactive prompts hide secret values.
- Secret values must not be accepted as ordinary command-line arguments.
- Profiles can carry user-defined role labels such as admin or user; labels are metadata, not proof of authorization.
- Authentication testing requires a user-configured safe verification endpoint or operation.
- Credentials are encrypted at rest and decrypted only when needed.

### 6.8 Assessment
- Two modes: passive and active.
- Active assessment requires explicit authorization confirmation.
- Built-in profiles: safe, standard, thorough.
- Users can create and save custom profiles.
- Users can select or exclude modules.
- Profiles do not override target scope or mandatory safety controls.
- Initial module candidates: authentication enforcement, authorization checks where prerequisites exist, security misconfiguration, HTTP methods, rate limiting, injection probes, and sensitive data exposure.
- Every module reports prerequisites and whether a check was performed, skipped, inconclusive, or produced a finding.
- A server error alone is not proof of a vulnerability.
- Non-destructive probes are the default. Destructive checks are excluded from v1 unless separately specified and explicitly gated.

### 6.9 Scan lifecycle
- Persist scan state and task progress.
- Support pending, running, paused, interrupted, completed, failed, and cancelled states.
- Persist task/check outcomes incrementally.
- Resume only eligible unfinished work; do not blindly repeat completed checks.
- Revalidate scope and authorization context before resuming active work.
- Support graceful cancellation.
- Enforce request budgets, concurrency, timeouts, and rate limits.

### 6.10 Findings
- Separate logical findings from scan-specific observations.
- Finding fields include title, severity, confidence, status, endpoint, description, impact, remediation, references, and fingerprint.
- Status values initially include confirmed, potential, inconclusive, false positive, and accepted risk (final lifecycle semantics to be specified).
- Repeated detections should map to one logical finding where fingerprint matching is sufficiently reliable.
- Preserve historical observations across scans.
- Users can update status and add notes.
- Finding matching must not merge distinct vulnerabilities merely because title and endpoint are similar.

### 6.11 Evidence
- PostgreSQL stores evidence metadata; local content-addressed storage holds evidence objects.
- Sanitize secrets and sensitive data before persistence.
- Store request/response excerpts and bounded metadata, not unlimited raw traffic.
- Hash objects with SHA-256 for integrity and deduplication.
- Enforce per-object and total storage limits.
- Shared evidence objects are deleted only when no records reference them.
- Evidence retention and explicit deletion are supported.

### 6.12 Reporting
- HTML and JSON reports.
- Single-scan and combined multi-scan reports.
- Include executive summary, scope, methodology, severity summary, findings, remediation, and sanitized evidence.
- Redaction is always enabled for known secrets; no ordinary report flag may expose stored credentials.
- Reports are local artifacts; database stores report metadata.
- Combined reports distinguish new, recurring, resolved/not observed, and reappeared findings without overstating that absence proves remediation.

### 6.13 History and deletion
- Preserve scan history by default.
- Permanent scan deletion requires explicit confirmation.
- Deleting a scan removes its tasks, check executions, observations, and unreferenced evidence.
- Logical findings with observations from other scans remain.
- If a finding loses all observations, the product must apply a documented retention policy rather than leave misleading current status.
- Project and target permanent deletion require explicit confirmation and clear impact summary.

### 6.14 Configuration and distribution
- Configuration levels: global, project, target.
- Precedence: CLI arguments > target > project > global > built-in defaults, subject to command-specific validation.
- Secrets are not ordinary config values.
- Linux is the primary supported platform for v1, especially Kali and Ubuntu.
- Local PostgreSQL is managed through Docker Compose or an existing user-managed PostgreSQL service.
- No mandatory cloud account, hosted service, or telemetry.

## 7. Non-functional requirements

- Security controls centralized and regression-tested.
- Predictable resource use on a modest workstation.
- Bounded memory, response sizes, concurrency, and request counts.
- Clear and actionable CLI errors.
- Stable JSON output for automation.
- Database migrations for every schema change.
- Structured logs with secret filtering.
- Reproducible development environment and CI.
- No network activity outside the configured scope.
- Graceful interruption and recovery.

## 8. v1 acceptance criteria

A v1 release candidate must demonstrate, on a local controlled test environment:

1. Initialize a workspace and PostgreSQL database from documented instructions.
2. Create separate projects and targets without cross-project data leakage.
3. Configure explicit scope and prove out-of-scope requests are blocked.
4. Discover endpoints from at least two supported sources and merge duplicates while preserving provenance.
5. Import a valid OpenAPI file and reject invalid input safely.
6. Register endpoints manually.
7. Add and use encrypted authentication profiles without leaking secrets to logs or reports.
8. Run passive and active checks against a controlled local test API.
9. Require active-scan authorization and enforce endpoint approval.
10. Persist scan progress and resume an interrupted scan without repeating completed checks unnecessarily.
11. Create findings and historical observations across multiple scans.
12. Generate HTML and JSON single-scan and combined reports.
13. Delete a scan safely while preserving shared evidence and findings with other observations.
14. Pass unit, integration, security, and end-to-end tests.
15. Provide backup/restore documentation and validate recovery in a test environment.
