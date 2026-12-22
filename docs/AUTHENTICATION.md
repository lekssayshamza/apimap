# Authentication profiles

An authentication profile describes one identity on one target in the selected project. Profile names are unique per target. Use a UUID or `--target` to disambiguate repeated names. Role labels are descriptive. The profile's displayed status follows its project and target lifecycle. Archived targets and projects restrict credential creation, changes, and testing.

```sh
apimap init --yes
apimap auth add --target production-api
apimap auth list --target production-api
apimap auth show readonly --target production-api --json
apimap auth update readonly --target production-api --role reader
apimap auth update readonly --target production-api --replace-credentials
apimap auth test readonly --target production-api --endpoint "GET /api/me" --confirm-authorized
apimap auth delete readonly --target production-api --confirm PROFILE_UUID
```

Apply the database migration through `apimap init --yes` or `apimap db upgrade`. Rerun `apimap init` to provision the workspace key if needed. Select the project normally or place `--project PROJECT` before `auth`. Credential prompts require an interactive terminal and mask entries. Command arguments can appear in process listings and shell history, so secret fields have no CLI flags. Metadata fields are for public text. Metadata updates require no credential input and keep the authentication method fixed.

The five methods are Bearer tokens, API key headers, Basic authentication, custom headers, and a session cookie. Header names use HTTP token syntax. APIMAP rejects empty credentials, control characters, unsafe cookie values, duplicate header names ignoring case, and reserved routing, framing, proxy, and transport headers. Basic credentials use UTF-8 before Base64 encoding. The cookie is attached to the explicit request and never loaded into a shared cookie jar. OAuth2 and authenticated vulnerability scanning are outside this milestone.

## Encryption and recovery

PostgreSQL stores profile metadata and a separate versioned credential record. AES-256-GCM authenticates deterministic JSON credential data with a fresh random 12-byte nonce. Associated data encodes the format version, project UUID, target UUID, profile UUID, and authentication method. Copying encrypted data into a different identity fails authentication. The ciphertext field includes the authentication tag. Creation, replacement, and deletion are transactional. Profile deletion cascades to its credential, and project and target deletion previews include profiles and encrypted records.

The 32-byte key lives in `credentials.key` under the workspace configuration directory, typically `~/.config/apimap/`. The directory is owner-only mode 0700 and the regular key file is owner-only mode 0600. APIMAP rejects symlinks and unsafe files. Workspace initialization publishes a new key atomically under the configuration lock. Existing key material is preserved on repeated initialization. If the key is missing and the configured database contains encrypted credentials, initialization fails. Restore the original key. Without it, those credentials cannot be recovered.

A database-only disclosure leaves the key separate from the encrypted records. A compromised OS account, process, or host may read the key or plaintext in memory. Python does not guarantee zeroization. Doctor checks the key read-only and checks for encrypted records when a database is available and the key is missing. Key rotation and credential backup and restore tooling are deferred.

## Controlled authentication test

A test requires explicit authorization and a concrete approved GET endpoint in the profile's own active target and project. APIMAP rechecks the selected endpoint’s approval, lifecycle, and profile revision before each hop, then evaluates the hop’s URL against current scope. An invocation sends credentials for a single profile and follows at most three in-scope redirects on the original origin. The existing transport enforces DNS and destination checks, verified TLS, timeouts, request and response bounds, and proxy isolation. Plain HTTP is limited to literal loopback addresses and still requires the target's loopback permission. This allows controlled local fixtures without transmitting credentials in cleartext over a network.

Output is limited to HTTP status or a sanitized transport error and an interpretation. A 2xx status means the endpoint accepted the request and establishes no role or privilege level. A 401 indicates missing or rejected authentication. A 403 indicates forbidden access and does not establish identity. Other statuses carry no authentication conclusion. Response bodies and sensitive headers stay out of output and persistence. Audit entries contain fixed actions and catalog IDs. Policy may still change after a request is admitted.
