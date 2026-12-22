# ADR 0003 · Project catalog, selection, and URL scope

## Status

Accepted for Milestone 2.

## Decisions

- Milestone 2 covers projects, targets, and offline scope evaluation. The roadmap now reflects that PostgreSQL infrastructure shipped in Milestone 1 and places HTTP transport controls in the next milestone.
- Projects have a stable globally unique slug and UUID. Target names are case-sensitive after trimming and NFC normalization, unique within a project, and resolved alongside target UUIDs. A composite scope-rule foreign key covers project and target ownership. Foreign keys restrict deletes so the application explicitly removes known dependents in a single transaction, leaving future dependencies protected.
- Mutations serialize on the project row. Scope reads take a shared lock on the same row. Permanent deletion requires the reviewed resource UUID and rechecks the reviewed state and counts before executing. Root URL and subdomain edits require confirmation and reject a stale target snapshot. Scope mutations update that snapshot's timestamp.
- Save the current project UUID in a separate owner-only workspace configuration file to avoid rewriting database settings or credentials. A global command-line override applies to the invocation. Validate the selected UUID against the database on use and require an active project for an implicit selection. A selection change is an atomic file replacement under the configuration lock. An ordinary database failure during selection triggers a compensating file restore. A process crash between the file change and the audit commit can leave a valid selection without its audit event.
- Use exact canonical hostname allow and exclude rules. Normalize DNS names with IDNA 2008 and nontransitional UTS #46, and normalize literal IPs without DNS. The root scheme and effective port apply to every allowed hostname. Opt-in subdomains apply to the root DNS hostname by label boundary. Path patterns are case-sensitive segment prefixes. Enabled path allow rules form an allowlist. Otherwise the root path defines the default prefix. Reject ambiguous path encodings and traversal. Exclusions always take precedence.
- Record fixed action names, local UID, timestamps, and resource UUIDs in the audit trail. Catalog mutations and audit events commit together. Retain audit identifiers after deletion without live foreign keys. Preview output omits candidate query values.

## Scope

The policy is deliberately limited to parsing and comparing URL strings. A positive decision is an input to future destination controls. IP range policy, DNS resolution, redirects, HTTP execution, SSRF protection, discovery, and assessment remain future work.
