# APIMAP Engineering Specification

**Project:** APIMAP  
**Expansion:** API Discovery & Security Assessment Framework  
**Document set:** Initial v1 engineering baseline  
**Status:** Design baseline for review, not an implementation contract for unresolved details

## Purpose

This document set translates the agreed APIMAP product direction into an engineering baseline for implementation planning and Codex-assisted development.

## Documents

- `PRD.md` — product goals, users, v1 scope, workflows, and acceptance criteria.
- `ARCHITECTURE.md` — modular-monolith architecture, package boundaries, interfaces, and runtime flow.
- `DATABASE.md` — relational data model, integrity rules, migrations, and evidence storage.
- `SECURITY.md` — threat model, credential handling, scope enforcement, HTTP safety, evidence protection, and audit.
- `CLI_SPEC.md` — command hierarchy, options, interaction behavior, output contracts, and exit codes.
- `IMPLEMENTATION_ROADMAP.md` — implementation milestones and acceptance gates.
- `HTTP_TRANSPORT.md` — implemented request policy, connection validation, limits, and residual risks.

## Important engineering caveat

The design discussions established product direction, but several security-sensitive implementation details still require validation before code is considered production-ready. In particular:

1. AES-GCM key protection and recovery must be reviewed for the supported Linux environments.
2. Connection-time IP validation is implemented through aiohttp's resolver and connector. See [ADR 0005](adr/0005-http-transport.md) for guarantees and review boundaries.
3. Active-scan authorization must be explicit, auditable, and cannot be reduced to a generic `--yes`.
4. Finding identity and scan-resume semantics need stable, testable definitions.
5. The exact OpenAPI versions/features and supported discovery techniques must be bounded for v1.

Any unresolved item is marked as a design decision or implementation gate. Codex must not silently invent behavior for these areas.

## Baseline principles

- Linux first, with Kali Linux and Ubuntu as primary development/test environments.
- Local-first CLI; no mandatory hosted service or telemetry.
- PostgreSQL for structured data.
- Local content-addressed storage for evidence.
- Explicit target scope; subdomains excluded by default.
- Discovery and assessment are separate operations.
- Active testing requires explicit authorization and confirmation.
- Built-in assessment modules only in v1; no arbitrary third-party plugin loading.
- Security controls are centralized and tested.
