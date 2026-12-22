# Endpoint inventory and OpenAPI import

Apply the inventory migration with `apimap db upgrade`, then create or select an active project and register a target. A global `--project SLUG_OR_UUID` overrides the current workspace project for one invocation.

```sh
apimap project use payments
apimap import openapi ./api-spec.yaml --target production-api
apimap endpoint add --target production-api --method GET --path /api/users --summary "List users"
apimap endpoint list --target production-api --status pending
apimap endpoint show ENDPOINT_UUID
apimap endpoint approve ENDPOINT_UUID
apimap endpoint reject ENDPOINT_UUID --note "Outside the API inventory"
apimap endpoint export --target production-api --format json
```

The list shows the endpoint UUID, method, path, target, review state, and source count. Show displays details and provenance. Export emits one JSON object with a project ID and slug and an array of endpoints, including public metadata and sources. Both list and export accept target and review-status filters.

## Identity and provenance

One endpoint is identified by its target UUID, uppercase standard method, and normalized path. Names inside templates such as `/users/{userId}` remain part of the identity. Path case and trailing slashes are preserved, so `/users` and `/users/` are distinct. APIMAP normalizes unreserved percent escapes and UTF-8 and rejects encoded separators, ambiguous ASCII escapes, dot segments, repeated slashes, backslashes, and malformed templates. Routes are origin-relative absolute paths. They are joined to the target's scheme, host, and effective port without prepending the target root path.

A manual registration contributes one manual source per endpoint. An OpenAPI source is keyed by SHA-256 of the original file plus its operation pointer. Identical file bytes at different locations share the same sources. Canonical aliases within a document may contribute separate operation pointers to one route. Re-import updates the existing source's last-seen time and preserves its first-seen time and UUID. A changed file becomes a new source, retaining the earlier version's provenance.

The first nonempty public summary and operation ID are retained. During an import, the first valid operation for a normalized identity supplies that file's metadata. A newly observed OpenAPI source updates the endpoint's structured metadata. Re-importing a known source refreshes provenance without replacing newer metadata. Manual registration preserves imported metadata. All registration paths preserve review status, review timestamp, reviewer UID, and note.

## OpenAPI support

The importer accepts OpenAPI 3.0.x and 3.1.x JSON and YAML files saved as UTF-8. Input must be a regular local file of at most 2 MiB. YAML is parsed with a safe loader, a 64-level nesting limit, and a 100,000-node limit. YAML aliases, merge keys, and duplicate mapping keys are rejected, as are duplicate JSON object keys. An import supports up to 2,000 path entries and 2,000 operations. JSON file extensions select JSON syntax, and YAML extensions select YAML syntax.

APIMAP reads the eight OpenAPI operations under `paths`. Path-item parameters are merged with operation-level parameters by name and location, with operation-level values taking precedence. Header parameter names are compared case-insensitively. The metadata projection retains parameter names, locations and required flags, content media types, response status codes, recognized local schema references, tags, and deprecation. Content-type parameters, schema bodies, examples, defaults, security declarations, credential-bearing header declarations, server URLs, and vendor extensions are omitted. Public summaries, labels and review notes are bounded and exclude URLs and credential-like text. Treat all retained names and labels as public inventory data.

Path items, parameters, request bodies, and responses support JSON Pointer references within the loaded document. Structural references joined with inline structural fields are rejected. Reference chains have a 32-hop maximum and cycles are reported. Recognized schema references such as `#/components/schemas/User` are preserved as pointers only. Schema bodies are never expanded, including recursive schemas. An external reference needed to extract an operation produces an issue, without accessing a network resource or another file.

Validation covers the fields APIMAP extracts. It does not attempt full OpenAPI or JSON Schema conformance and does not extract callbacks, webhooks, or OpenAPI 2.x and 3.2.x operations. Missing optional metadata is accepted. An unreadable or unsupported document ends before any database write. For mixed documents, APIMAP commits the valid operations together, reports issues individually, and exits with code `5`. If no operation can be imported from an invalid document, the command exits with code `2`. The summary only reports committed endpoints and source counts.

## Review and scope

New imported and manual endpoints begin pending. Imports can retain out-of-scope declarations as pending records for inspection. Manual add refuses out-of-scope paths. Approval evaluates current project and target lifecycle and scope inside the transaction that records the review. Rejecting may record a public note. An explicit review replaces the previous review fields, while re-import leaves them intact. An archived target remains inspectable and cannot receive imports, manual registrations, or new reviews.

For a route template, APIMAP evaluates the fixed prefix against scope and denies approval if a possible single-segment expansion overlaps an enabled path exclusion. This may conservatively deny a route with fixed text in a template segment. For example, an exclusion at `/users/internal` prevents approval of `/users/{id}`, but leaves `/users/public` eligible if the other scope rules permit it.

Changing target scope does not rewrite an earlier approval. Future assessment execution must evaluate each concrete URL immediately before use and enforce DNS, redirects, and the actual connection destination. The configured PostgreSQL connection is the inventory's only application network I/O. It makes no requests to targets or remote references and performs no target DNS resolution.
