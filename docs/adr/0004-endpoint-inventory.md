# ADR 0004 · Endpoint identity, provenance, and offline import

## Status

Accepted for Milestone 3.

## Decisions

- Bring the inventory and OpenAPI import milestone ahead of HTTP transport and credential work. Use the singular `endpoint` command group specified in the milestone brief.
- Use one endpoint identity for manual and imported operations. Preserve case-sensitive paths, named template expressions, and trailing slashes. Reuse the existing URL path normalization for literal text. A future discovery adapter can provide the same registration and provenance records.
- Keep operation metadata in a validated JSONB projection on the endpoint. Store separate source records with composite ownership and stable identities. First nonempty labels are stable, and a newly observed OpenAPI source updates the structured projection. Re-observing an existing source refreshes provenance without resetting reviews or replaying old metadata.
- Use PyYAML safe construction and focused validation of projected OpenAPI fields. Read a single bounded regular local file before persistence. Only resolve JSON Pointers inside the loaded document, with cycle and depth protection. Keep schema references as metadata without expansion.
- Allow in-scope manual registrations and keep imported declarations pending. Check current scope on explicit approval under the existing project lock. A template must have a covered fixed prefix and cannot overlap any enabled exclusion. Approval records inventory review and still requires concrete URL checks before future network use.
- Use the catalog's transaction and audit conventions for registration, import, and reviews. Delete endpoint sources and endpoints as part of the existing UUID-confirmed project or target deletion workflow. Audit event UUIDs survive resource deletion.

[Endpoint inventory and OpenAPI import](../ENDPOINT_INVENTORY.md)
