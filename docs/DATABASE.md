# Database and Persistence Specification

## 1. Storage architecture

- PostgreSQL stores structured application data.
- Local filesystem stores evidence objects using content-addressed storage.
- Reports are local output artifacts; PostgreSQL stores report metadata.
- Configuration and encryption key material live in a protected local workspace.
- No mandatory remote storage.

## 2. Core entities

### Workspace
Local installation-level configuration. Initial v1 is single-user; no user/account table is required unless a concrete feature needs it.

### Project
- `id UUID PRIMARY KEY`
- `name`
- `description NULL`
- `status` (active/archived)
- `created_at`, `updated_at`

Project names should have a documented uniqueness policy. Do not assume global uniqueness unless selected.

### Target
- `id UUID PRIMARY KEY`
- `project_id UUID NOT NULL`
- `name`
- `base_url`
- `status`
- `created_at`, `updated_at`

Use composite uniqueness/foreign-key patterns where needed to ensure project ownership consistency.

### Target scope rule
- `id`
- `target_id`
- `rule_type` (allow_host, deny_host, allow_path, deny_path, allow_ip_range, deny_ip_range)
- `pattern` or normalized network value
- `enabled`
- `created_at`, `updated_at`

Do not rely on string-prefix matching for hosts or paths. Scope interpretation belongs to a canonicalization and policy component.

### Discovery
- `id`
- `project_id`
- `target_id`
- `mode`
- `status`
- `configuration_snapshot JSONB`
- `started_at`, `completed_at`
- summary counters and diagnostic metadata

### Endpoint
- `id`
- `project_id`
- `target_id`
- `method`
- `normalized_path`
- `display_path`
- `approval_status`
- `validation_status`
- `first_discovered_at`
- `last_observed_at`
- `created_at`, `updated_at`

Unique identity initially: `(target_id, method, normalized_path)`. Method normalization and path canonicalization must be deterministic and tested. Decide how to represent wildcard/template paths and trailing slashes before migration is frozen.

### Discovery source
Join/provenance record connecting an endpoint to discovery execution and source details:
- `id`
- `project_id`
- `target_id`
- `endpoint_id`
- `discovery_id`
- `source_type`
- `source_locator` (sanitized)
- `confidence`
- `metadata JSONB`
- `observed_at`

Preserve multiple sources for one endpoint.

### Endpoint observation
- `id`
- `project_id`
- `target_id`
- `endpoint_id`
- `discovery_id NULL`
- observed method/path/parameter/schema metadata
- `observed_at`
- content/metadata hash where useful

Historical observations must not be overwritten.

### Authentication profile
- `id`
- `project_id`
- `target_id`
- `name`
- `auth_type`
- `role_label NULL`
- `credential_record_id`
- `created_at`, `updated_at`

Unique profile name per target. Role labels are descriptive metadata only.

### Encrypted credential record
- `id`
- `project_id`
- `target_id`
- `auth_profile_id`
- `format_version`
- `algorithm`
- `key_id`
- `nonce`
- `ciphertext`
- `created_at`, `updated_at`

Use authenticated encryption. Bind ciphertext to context with associated authenticated data, including stable identifiers and format version, so ciphertext cannot be copied to another profile/target undetected. Avoid storing a redundant authentication tag if the chosen library returns it appended to ciphertext; define one representation.

### Assessment profile
- `id`
- `project_id NULL` for global built-ins or project-specific profile
- `name`
- `description`
- `is_builtin`
- `configuration JSONB`
- `created_at`, `updated_at`

Built-ins must not be modified in place. Users can copy them.

### Scan
- `id`
- `project_id`
- `target_id`
- `assessment_profile_id NULL`
- `mode`
- `status`
- `configuration_snapshot JSONB`
- `authorization_context JSONB` (non-secret metadata only)
- `started_at`, `completed_at`
- counters and error summary

Store project ID and target ID, and enforce that the target belongs to that project using composite constraints.

### Scan task
- `id`
- `project_id`
- `target_id`
- `scan_id`
- `endpoint_id`
- stable `task_key`
- `status`
- `attempt_count`
- `started_at`, `completed_at`
- `last_error_code` and sanitized error summary

Unique `(scan_id, task_key)`.

### Check execution
- `id`
- `project_id`
- `target_id`
- `scan_id`
- `scan_task_id`
- `module_id`
- `module_version`
- `check_key`
- `status`
- `result JSONB` (bounded, sanitized)
- `started_at`, `completed_at`

Use stable unique keys to make resume/idempotency safe.

### Finding
- `id`
- `project_id`
- `target_id`
- `endpoint_id NULL` when finding is target-wide
- `fingerprint`
- `title`
- `severity`
- `confidence`
- `current_status`
- description, impact, remediation, references
- `first_detected_at`, `last_detected_at`
- `created_at`, `updated_at`

Fingerprint algorithm must be versioned and documented. Do not merge solely by title. Candidate inputs include module ID, canonical weakness type, endpoint identity, and relevant parameter/location context.

### Finding observation
- `id`
- `project_id`
- `target_id`
- `finding_id`
- `scan_id`
- `result` (detected, not_observed, inconclusive, error)
- observed severity/confidence
- `observed_at`
- optional summary

Unique constraints must prevent accidental duplicate observations for the same finding/scan/check context.

### Finding note / status history
Use a separate history table for user status changes and notes:
- `id`
- `project_id`
- `target_id`
- `finding_id`
- `event_type`
- `old_value`, `new_value`
- `note`
- `created_at`

### Evidence metadata
- `id`
- `project_id`
- `target_id`
- `finding_observation_id`
- `object_hash` (SHA-256)
- `object_size`
- `content_type`
- `evidence_type`
- sanitized metadata
- `created_at`

Evidence objects may be referenced by multiple metadata records. Deletion must be reference-aware.

### Report
- `id`
- `project_id`
- `target_id`
- `format`
- `report_scope` (single_scan or combined)
- scan ID or explicit report-scan join table
- output path
- schema/template version
- redaction settings
- generated_at

### Audit event
- `id`
- `project_id NULL`
- `target_id NULL`
- `actor` (initially local OS user metadata; do not treat as strong identity)
- `event_type`
- resource type/id
- sanitized event metadata
- `created_at`

Never store secrets, raw credentials, or unredacted sensitive response bodies in audit events.

## 3. Referential integrity

- Every target belongs to one project.
- Every endpoint belongs to one target and project.
- Every scan belongs to one target and its project.
- Every finding belongs to one target/project and optionally an endpoint belonging to that same target.
- Every observation references a finding and scan from the same target/project.
- Every auth profile and credential record belongs to the same target/project.
- Use composite foreign keys where needed to enforce ownership consistency.
- Prefer restrictive deletion semantics for historical records; use explicit application deletion workflows.

## 4. Indexes

Initial candidates:
- targets `(project_id, status)`
- endpoints unique `(target_id, method, normalized_path)`
- endpoints `(target_id, approval_status)`
- discoveries `(target_id, started_at DESC)`
- scans `(target_id, started_at DESC)`
- scans `(project_id, status)`
- scan_tasks `(scan_id, status)`
- check_executions `(scan_id, status)`
- findings `(target_id, current_status, severity)`
- findings `(target_id, fingerprint)` unique as appropriate
- finding_observations `(finding_id, observed_at)`
- finding_observations `(scan_id)`
- evidence `(finding_observation_id)`
- audit_events `(project_id, created_at DESC)`

Validate indexes against actual query patterns. Avoid indexing every JSONB field preemptively.

## 5. Transactions and concurrency

- Multi-record operations use explicit transactions.
- Scan task claiming must be concurrency-safe.
- Use row locks or atomic status transitions to prevent two workers from claiming the same task.
- Evidence file writes should use a temporary file, fsync where appropriate, atomic rename, then metadata commit with reconciliation strategy.
- A crash must not leave a committed evidence reference to a partial object.
- Orphan objects can be found by a maintenance/doctor command and safely reconciled.
- Do not hold database transactions open while waiting for network requests.

## 6. Evidence object storage

Suggested root:
`~/.local/share/apimap/evidence/sha256/`

Path layout:
`sha256/<first-two-hex>/<full-sha256>`

Requirements:
- Hash sanitized bytes.
- Atomic writes.
- Verify hash on read when appropriate.
- Enforce object and total storage limits.
- Never use untrusted filenames as storage paths.
- Restrictive directory/file permissions.
- Reference-aware deletion.
- Backup and restore must include evidence objects.

## 7. Deletion and retention

- Archive projects/targets by default.
- Permanent deletion requires explicit confirmation.
- Scan deletion removes scan tasks, check executions, scan observations, and report metadata if policy says reports are scan-owned.
- Preserve logical findings if they have observations from other scans.
- If a finding has no remaining observations, mark it historical/unobserved or delete it according to an explicit policy; never silently leave a misleading active status.
- Delete an evidence object only when no metadata record references its hash.
- Retention jobs must be explicit, observable, and tested.

## 8. Migrations and backups

- Alembic owns all schema changes.
- No automatic destructive schema reset.
- `doctor` reports migration drift but does not silently mutate.
- Backups must include PostgreSQL data, evidence objects, configuration needed for recovery, and separately protected encryption key material.
- Document restore order and verify with automated recovery tests.
