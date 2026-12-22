# Projects, targets, and scope

Initialize the workspace and apply the catalog migration with `apimap init` and `apimap db upgrade`. See the [PostgreSQL guide](WORKSPACE_DATABASE.md) for database setup.

## Projects and targets

```sh
apimap project create --name "Payments" --slug payments
apimap project use payments
apimap project list --status active
apimap project show payments
apimap target add --name production-api --url https://api.example.com
apimap target add --name staging-api --url https://staging.example.com:8443/v1
apimap --project payments target list --status active
apimap target show production-api
```

A project has a stable slug and an internal UUID. Target names are unique within a project. Project commands identify projects by slug or UUID. Target commands identify targets by name or UUID within the selected project.

`project use` saves the active project UUID in the owner-only `current-project` file under the workspace configuration directory. APIMAP writes it atomically under the configuration lock and leaves unrelated settings intact. Use `--project` before a command to override it for that invocation. If the saved project is missing or archived, select another active project or use an explicit override to inspect archived records.

Subdomain inclusion starts disabled. Set `--include-subdomains` at registration or edit the target. A root URL or subdomain setting change requires explicit confirmation.

Target inspection also displays the private-network and loopback exceptions. These affect the transport's IP checks after URL authorization. Scope preview continues to evaluate URLs offline. [Transport guide](HTTP_TRANSPORT.md)

```sh
apimap target edit production-api --include-subdomains --yes
apimap target edit production-api --no-include-subdomains --yes
```

Existing rules stay attached to a target when its root changes. Review them alongside the proposed new root. Archived projects and targets preserve their records and rules. Use `project archive PROJECT` or `target archive TARGET` for ordinary retirement. To permanently delete, use the separate `delete` command, which shows the named resource and dependent counts. At the prompt, type its exact UUID, or supply `--confirm UUID` for unattended use. Audit events survive either operation.

## Rules and preview

```sh
apimap target scope add production-api --allow-host staging.api.example.com
apimap target scope add production-api --exclude-host internal.api.example.com
apimap target scope add production-api --allow-path /v2/
apimap target scope add production-api --exclude-path /v2/admin/
apimap target scope show production-api
apimap target scope preview production-api --url https://staging.api.example.com/v2/users
```

Use the UUID from `target scope show` with `target scope remove TARGET RULE_UUID`, `target scope disable TARGET RULE_UUID`, or `target scope enable TARGET RULE_UUID`. Disabled rules remain listed and have no effect on matching. Canonically equivalent rules with the same effect and category are duplicates.

The evaluator applies the following policy.

1. Parse a well-formed absolute HTTP or HTTPS URL. Reject an archived project or target.
2. Apply matching host exclusions, then matching path exclusions. A host rule matches an exact canonical hostname or IP literal. A path rule matches its whole prefix or descendants separated by a slash. A matching exclusion denies the URL even when an allow rule matches. For multiple path matches, the longest prefix explains the decision.
3. Require the registered scheme and effective port. An omitted port means 80 for HTTP and 443 for HTTPS. This gate also applies to added hosts and included subdomains.
4. Allow the root host, exact enabled host allows, and descendants of the root DNS hostname when subdomain inclusion is enabled. Descendant matching uses whole DNS labels.
5. Require a matching path allow rule when any path allow rule is enabled. Otherwise the root URL's path is the default prefix. Root path `/` covers all paths.

For a target rooted at `https://api.example.com`, with only the exclusion `/admin/` configured:

| Candidate | Decision |
| --- | --- |
| `https://API.EXAMPLE.COM.:443/users` | Allowed after normalization |
| `https://api.example.com/admin` | Denied by the path exclusion |
| `https://api.example.com/administrator/` | Allowed because the path segment differs |
| `https://staging.api.example.com/users` | Denied until an explicit host rule or subdomain inclusion allows it |
| `https://evil-api.example.com/users` | Denied even with subdomain inclusion |
| `http://api.example.com/users` or `https://api.example.com:8443/users` | Denied by the scheme and port gate |

Preview accepts repeated `--url` options and exits with code `4` if any candidate is denied. Output includes the applicable rule or default policy and omits query contents.

## Normalization and limits

DNS hostnames use lowercase ASCII IDNA labels with nontransitional UTS #46 mapping and omit a single final DNS dot. IPv4 uses dotted decimal, IPv6 is compressed and bracketed in URLs, and IP literals have no subdomain expansion. Unbracketed IPv6 is accepted in a host rule. Explicit default ports normalize away.

Paths are case-sensitive. APIMAP normalizes unreserved percent escapes and UTF-8 path encoding. It rejects dot segments, repeated separators, encoded reserved ASCII delimiters, invalid UTF-8, backslashes, fragments, userinfo, and ambiguous compatibility characters. Target roots also omit query strings. Candidate query strings do not affect matching.

URL evaluation is offline. It never sends HTTP requests, performs DNS resolution, or discovers subdomains. An allowed decision applies only to the configured URL policy. Actual request safety will require IP destination policy, DNS and connection-time checks, and redirect enforcement. PostgreSQL connections used to store and read the catalog are independent of target URLs.
