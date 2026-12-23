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
- `name`, optional `description`
- `slug`, globally unique and stable
- `status` (active/archived)
- `created_at`, `updated_at`, `archived_at`

Display names may repeat. The slug is a lowercase ASCII identifier derived from the name or supplied explicitly. Names are required and have a 120-character limit. A lifecycle check pairs `archived_at` with archived status.

### Target
- `id UUID PRIMARY KEY`, `project_id UUID NOT NULL`
- `name`, optional `description`
- `root_url` and `root_hostname`, normalized by the scope URL parser
- `status` (active/archived), `include_subdomains` (default false)
- `allow_private_networks BOOLEAN NOT NULL DEFAULT false`, `allow_loopback BOOLEAN NOT NULL DEFAULT false`
- `created_at`, `updated_at`, `archived_at`

The project foreign key restricts deletion. A target name is unique within its project and compared exactly after trimming and NFC normalization. The `(project_id, id)` unique key supports composite references from scope rules and future dependent tables. An index on `(project_id, status)` supports filtered target lists.

Alembic revision `0004_transport_policy` adds the two network-policy columns to existing targets with restrictive defaults. Confirmed edits commit alongside fixed audit actions `target.private_networks_enabled`, `target.private_networks_disabled`, `target.loopback_enabled`, and `target.loopback_disabled`. Each event has the owning project and target IDs. Transport responses are held in memory for the caller.

### Target scope rule
- `id UUID PRIMARY KEY`, `project_id`, `target_id`
- `effect` (allow/exclude), `category` (host/path)
- `pattern` (normalized exact host or path-segment prefix)
- `enabled`, `created_at`, optional `description`

The composite foreign key points to `targets(project_id, id)` and restricts deletes. A unique constraint on `(project_id, target_id, effect, category, pattern)` catches duplicates, including disabled rules. Opposite effects may share a pattern because exclusions take precedence. Rules apply to URLs. The transport checks resolved IP policy separately. See the [scope guide](SCOPE_MANAGEMENT.md).

### Discovery run

Implemented table `discovery_runs` has UUID identity, project and target ownership, status,
UTC start and finish timestamps, and a JSONB details projection containing selected methods,
validated limits, counters, and method outcomes. Composite target ownership is enforced.

### Discovery candidate

Implemented table `discovery_candidates` has UUID identity and composite run ownership,
a sanitized URL, nullable method, pending review status, UTC observation timestamps, and
typed JSONB metadata containing category, confidence, and distinct sources. The unique
key over run, URL, and method treats null methods as equal. Confirmed target deletion
cascades to its runs and candidates. Endpoint provenance retains stable passive source identities.

### Endpoint

- `id UUID PRIMARY KEY`, `project_id`, `target_id`
- `method`, canonical route `path`
- Optional `summary` and `operation_id`
- `operation_metadata JSONB`, a typed projection of parameters, request and response content, tags, and deprecation
- `review_status` (pending/approved/rejected), optional `review_note`, `reviewed_at`, `reviewed_by` (local Unix UID)
- `created_at`, `updated_at`

The endpoint identity is unique by `(target_id, method, path)`. The composite foreign key `(project_id, target_id)` references `targets(project_id, id)`. A unique key over `(project_id, target_id, id)` supports child ownership constraints. The index on `(project_id, review_status)` supports filtered project lists. Review fields are checked for consistency with the status. The method and path are normalized in the domain. Named templates and trailing slashes are preserved.

### Endpoint source

- `id UUID PRIMARY KEY`, `project_id`, `target_id`, `endpoint_id`
- `source_type` (openapi/manual), `source_identifier`, optional `source_location`
- Optional `document_hash` (SHA-256 of original file bytes), `document_title`, `document_version`
- `first_seen_at`, `last_seen_at`

A source belongs to its endpoint through a restrictive composite foreign key `(project_id, target_id, endpoint_id)`. Each `(endpoint_id, source_type, source_identifier)` is unique. Manual provenance uses a fixed identifier. OpenAPI provenance hashes the document fingerprint together with its operation pointer. The pointer and document fingerprint are also stored independently. Re-import refreshes last-seen timestamps. Raw documents, security declarations, and example or default values stay outside the database.

### Discovery source (planned)

A future discovery input will use the shared endpoint identity. Planned discovery provenance includes project, target, endpoint and discovery IDs, source type, sanitized locator, confidence, bounded metadata, and observation time. The inventory begins with OpenAPI and manual sources.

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

### Authentication profiles and credential records

Revision `0006_authentication` creates `auth_profiles` and `encrypted_credentials`.
Profiles store UUIDs, target and project IDs, unique names within each target, an
authentication method, optional description and role, and timestamps. Status follows
the owning target and project. The target foreign key includes the project ID.

Each profile has one encrypted credential written in the same transaction. The
credential row stores its UUID, the composite project, target, and profile identity,
the format version, nonce, ciphertext with integrated authentication tag, and timestamps.
The composite foreign key and uniqueness constraint enforce credential ownership.
Deletion cascades from target to profile to credential. Audit events retain an optional
profile UUID without a foreign key so deletion preserves history.
See the [authentication guide](AUTHENTICATION.md) for associated data and key storage.

### Assessment profiles

`assessment_profiles` stores custom definitions with UUIDs, owning project UUID,
normalized name, optional description, timestamps, and a bounded JSONB configuration
object. Names are unique within each project. Built-in presets live in code.
The project foreign key restricts deletion until its custom profiles are removed.

### Scans

`scans` stores scan UUID, project and target UUIDs, optional live custom profile UUID,
mode, status, timestamps, and an optional fixed failure code. A composite target
foreign key enforces ownership. A composite profile foreign key clears only the live
profile UUID when the profile is deleted. Both JSONB snapshots remain immutable,
including through SQL updates. The configuration snapshot retains the original
profile identity and settings, selected module versions, check keys, task kinds,
endpoint UUIDs, and authentication profile UUIDs. The authorization object records
effective scope, local actor UID, and active acknowledgment time when applicable.

### Scan tasks

`scan_tasks` stores task UUID, project, target, and scan UUIDs, module ID and version,
task kind, stable task key, status, attempts, timestamps, and an optional fixed
failure code. The composite scan foreign key enforces project and target ownership.
The endpoint foreign key includes the project and target. A check constraint
requires an endpoint UUID for endpoint tasks and a null reference for target tasks.
The database enforces uniqueness of `(scan_id, task_key)` and checks that the key
uses the stored module ID, version, and subject. The storage attempt bound is 16.
M8B permits interrupted attempts to resume up to the same storage bound.

### Check executions

`check_executions` stores check UUID, project, target, scan and task UUIDs, module ID
and version, check key, outcome, timestamps, and a bounded structured JSONB result.
Its composite foreign key includes both ownership and module identity. Its
`(scan_task_id, check_key)` pair is unique. The repository validates check
membership against the pinned scan declaration. The database checks the result
object's size, field names, and allowed reason, rating, and HTTP status values.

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
- `id UUID PRIMARY KEY`, `project_id`, optional `target_id` and `rule_id`
- `actor_uid` (local Unix UID for attribution), `action`, `created_at`

Catalog and inventory events record fixed action names and resource UUIDs, with no free-form payload. Events survive resource deletion, so audit identifiers intentionally have no live foreign keys. Query history by `(project_id, created_at)`. Database catalog changes and their events share a transaction.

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
- scans `(project_id, target_id, created_at, id)` and `(project_id, assessment_profile_id)`
- scan_tasks `(scan_id, status, task_key)` and `(project_id, target_id, endpoint_id)`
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
- Assessment writes lock the parent scan for task and check updates. Task creation returns the existing stable identity. Check creation returns an identical observation or rejects a conflict.
- Future scan task claiming must be concurrency-safe.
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
- A project or target with scan history can be archived. Its history prevents
  permanent deletion in M8A. Custom profiles can be deleted independently.
- Future retention workflows must account for all dependent assessment records.
- Preserve logical findings if they have observations from other scans.
- If a finding has no remaining observations, mark it historical/unobserved or delete it according to an explicit policy; never silently leave a misleading active status.
- Delete an evidence object only when no metadata record references its hash.
- Retention jobs must be explicit, observable, and tested.

## 8. Migrations and backups

- Alembic owns all schema changes.
- `0001_workspace` is the original baseline. `0002_catalog` adds projects, targets, scope rules, and audit events. `0003_inventory` adds endpoints, endpoint sources, and nullable endpoint UUIDs on audit events.
- `0007_assessment` extends `0006_authentication` with the four assessment tables.
  An empty assessment schema can be downgraded. The downgrade locks the tables
  and refuses to drop them when assessment records exist.
- No automatic destructive schema reset.
- `doctor` reports migration drift but does not silently mutate.
- Backups must include PostgreSQL data, evidence objects, configuration needed for recovery, and separately protected encryption key material.
- Document restore order and verify with automated recovery tests.

## Discovery persistence

Revision 0005_discovery adds discovery_runs and discovery_candidates. Composite foreign keys enforce target ownership and run ownership. Candidates are unique by run, sanitized URL, and nullable method with NULLS NOT DISTINCT. JSONB holds typed source projections and run limits/outcomes. Discovery history cascades with confirmed target deletion. Existing endpoint_sources accepts passive provenance with stable fingerprints.

See the [passive discovery guide](PASSIVE_DISCOVERY.md).

## Crawl progress and validation

Milestone 7 uses the existing discovery candidate JSON for optional validation observations. Checkpoints update existing run-owned candidate rows and retain their UUIDs and first-seen timestamps. No migration is required. Endpoint promotion continues to use the existing inventory transaction and review-preserving reconciliation.

See the [controlled crawling guide](CONTROLLED_CRAWLING.md).

## Execution control

Revision 0008_execution follows 0007_assessment. It adds scan_executions with a
scan primary key, composite project/target/scan foreign key, nullable owner token,
lease acquisition/heartbeat/expiry timestamps, authorization expiry, revocation
and cancellation timestamps, and bounded request count. The lease shape and
request bounds have named checks. An expiry index supports inspection.

Task rows gain a bounded requests_used counter. The pending-task check permits
recovered attempts 1 through 15 with their original start timestamp. The snapshot
protection trigger permits explicit interrupted-scan recovery while preserving
completed, failed, and cancelled terminal records. Downgrade refuses to remove
execution-control rows or recovered pending tasks and restores M8A constraints.
The parent scan lock coordinates acquisition, heartbeat, request admission, task
changes, check writes, and completion across processes. Every managed execution
mutation requires the unexpired owner's token. Control requests for cancellation
and revocation use the same lock independently of execution ownership.

## HTTP configuration observations

Revision 0009_http_headers extends the existing check_executions result CHECK.
The object remains bounded to 1024 bytes and rejects unexpected fields. Optional
detail and remediation values belong to a fixed safe vocabulary. Advertised
methods are bounded to nine standardized names. Domain validation also requires
unique method evidence. Existing four-field results remain valid. The migration
adds no tables or columns, and downgrade refuses to discard extended results.
This constraint change is required because M8A intentionally rejected all
explanatory result fields.


Revision 0010_http_accuracy adds the fixed unsupported-method diagnostic to the
same bounded result CHECK. All earlier diagnostic values, field restrictions,
and method-evidence bounds remain valid. Downgrade locks the check table and
refuses to remove the new diagnostic while any observation uses it. Migration
0009_http_headers is preserved.

## Authentication comparison observations

Revision `0011_authentication_comparison` extends the existing check-result JSONB
constraint with an optional numeric `authenticated_http_status` (100–599) and a
fixed authentication-comparison diagnostic vocabulary. `http_status` remains the
anonymous status. Results remain JSON objects with an explicit key allowlist and
the 1,024-byte serialized limit. Existing reason, severity/confidence, and advertised
method constraints and M9A observations are preserved. An unset authenticated status
is omitted from serialization. Downgrade takes an exclusive check-table lock and
refuses while the new field (including null) or any new diagnostic remains; it
never deletes or rewrites evidence. The module's authentication-selection maximum
is pinned inside the existing immutable configuration snapshot, without a new table.

Revision `0012_authentication_redirects` adds the fixed redirected-comparison
diagnostic to the same 1,024-byte CHECK, preserving all previous keys and values.
Downgrade locks the check table and refuses while that diagnostic is present.
Redirect URLs and locations are never persisted in check results. No new result
field is needed: the final statuses and fixed diagnostic retain the safe evidence.
New scan snapshots pin `requires_authentication` as true or false independently
of the selection maximum. Historical snapshots omit this pin; execution projects
the historical prerequisite as false without rewriting the stored JSON. Current
declarations still validate references; a current authentication requirement rejects
such a historical plan even when it already contains authentication profile IDs.

## Reviewed V2 assessment plans

The configuration JSONB stores explicit format version 2, resolved settings,
module execution contracts, authoritative reference pins, and execution ceilings.
The authorization JSONB stores the same effective scope and actor fields as V1
plus a version 1 confirmation receipt. Scan ownership, scope, and the versioned
canonical configuration together determine the receipt digest.

Plan acceptance holds the exclusive project lock, verifies current references,
and inserts both JSONB documents in the same transaction. Existing size
constraints and the snapshot immutability trigger apply. The ordinary V1
insertion API rejects V2. V2 task and result writes require the existing
execution lease.

Authentication profile `updated_at` doubles as the V2 revision. Each profile
update records the later of the observed clock and the previous revision plus
one microsecond. Metadata updates and credential replacements use the same
locked transaction. Historical V1 scan and authorization JSON are unchanged.
This phase requires no schema migration.
