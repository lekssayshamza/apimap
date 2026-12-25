# CLI Specification

## 1. CLI design

- Framework: Typer.
- Presentation: Rich.
- Primary platform: Linux, especially Kali Linux and Ubuntu.
- Support interactive and non-interactive workflows.
- Support stable JSON output.
- `--no-color`, `--verbose`, `--quiet`, and `--help` behavior must be consistent.
- Never place secrets in command-line arguments.

## 2. Command hierarchy

```text
apimap
├── init
├── doctor
├── version
├── db
│   ├── status
│   ├── start
│   ├── stop
│   ├── upgrade
│   └── backup
├── project
│   ├── create
│   ├── list
│   ├── show
│   ├── use
│   ├── archive
│   └── delete
├── target
│   ├── add
│   ├── list
│   ├── show
│   ├── edit
│   ├── scope (show, add, remove, enable, disable, preview)
│   ├── archive
│   └── delete
├── auth
│   ├── add
│   ├── list
│   ├── show
│   ├── update
│   ├── test
│   └── delete
├── discover
├── import
│   └── openapi
├── endpoint
│   ├── add
│   ├── list
│   ├── show
│   ├── approve
│   ├── reject
│   └── export
├── profile
│   ├── list
│   ├── show
│   ├── create
│   ├── copy
│   ├── edit
│   └── delete
├── scan
│   ├── run
│   ├── list
│   ├── show
│   ├── pause
│   ├── resume
│   ├── cancel
│   └── delete
├── findings
│   ├── list
│   ├── show
│   ├── update
│   ├── note
│   └── export
├── report
│   ├── generate
│   └── list
└── config
    ├── show
    ├── get
    └── set
```

`target scope` may be implemented as a subcommand group with `show`, `add`, `remove`, and `preview`.

## 3. Global options

Candidate global options:
- `--project, -p`
- `--config`
- `--no-color`
- `--verbose, -v`
- `--quiet, -q`
- `--format table|json` where applicable
- `--help, -h`
- `--version, -V`

Avoid ambiguous `--profile`. Use:
- `--scan-profile` for assessment profile.
- `--config-profile` only if named configuration profiles are implemented.

Project selection:
- Explicit `--project` takes precedence.
- Otherwise use current workspace default if configured.
- Without a saved selection, target commands direct the user to `project use` or `--project`.
- The saved project must be active. Supply an archived project's slug or UUID explicitly to inspect its targets and rules.

## 4. Initialization and health

`apimap init`
- Interactive first-run wizard.
- Safe to rerun.
- Never overwrite existing data silently.
- Checks Python, filesystem, encryption key, PostgreSQL, Docker if managed DB selected, and migrations.
- Can configure managed Docker PostgreSQL or an existing PostgreSQL server.

`apimap doctor`
- Read-only diagnostics.
- Does not silently repair or migrate.

`apimap version`
- Prints application and relevant schema version.

## 5. Database

- `apimap db status`
- `apimap db start`
- `apimap db stop`
- `apimap db upgrade`
- `apimap db backup --output PATH`

Start/stop controls only APIMAP-managed Docker PostgreSQL. Never stop an external user-managed database.

Backup must include coordinated database/evidence/config/key recovery material and explain encryption of the backup. Do not silently produce an unprotected archive containing the master key.

## 6. Projects

- `apimap project create [--name NAME] [--slug SLUG] [--description TEXT]`
- `apimap project list [--status active|archived]`
- `apimap project show SLUG_OR_UUID`
- `apimap project use SLUG_OR_UUID`
- `apimap project archive SLUG_OR_UUID`
- `apimap project delete SLUG_OR_UUID [--confirm UUID]`

Creation prompts for a missing name in a terminal. `project use` saves an active UUID in the workspace. Archiving preserves targets, rules, inventory, and sources. Permanent deletion shows the project name, dependent counts, and UUID. Type that UUID at the terminal prompt or supply it with `--confirm UUID`.

## 7. Targets and scope

- `apimap target add --url URL [--name NAME] [--description TEXT] [--include-subdomains]`
- `apimap [--project PROJECT] target list [--status active|archived]`
- `apimap target show TARGET`
- `apimap target edit TARGET [--name NAME] [--url URL] [--description TEXT] [--include-subdomains|--no-include-subdomains] [--yes]`
- `apimap target edit TARGET [--allow-private-networks|--no-allow-private-networks] [--allow-loopback|--no-allow-loopback] [--yes]`
- `apimap target scope show TARGET`
- `apimap target scope add TARGET --allow-host|--exclude-host|--allow-path|--exclude-path PATTERN`
- `apimap target scope remove TARGET RULE_UUID`
- `apimap target scope enable TARGET RULE_UUID`
- `apimap target scope disable TARGET RULE_UUID`
- `apimap target scope preview TARGET --url URL [--url URL]`
- `apimap target archive TARGET`
- `apimap target delete TARGET [--confirm UUID]`

Targets resolve by name or UUID within the selected project. Subdomains are excluded by default. Editing a root URL or changing subdomain inclusion shows the proposed changes and requires a terminal confirmation or `--yes`. Scope rule commands take explicit options and rule UUIDs. Preview prints policy reasons and exits with `4` if any candidate is denied. Target deletion requires the target UUID and displays the effect on its rules. See [scope management](SCOPE_MANAGEMENT.md).

`target show` displays private-network and loopback permissions. Confirm changes to either permission at the terminal prompt or with `--yes`. Both permissions default to false and can be changed only for an active target in an active project. These settings affect the Python transport. Discovery and the controlled authentication test use the transport. [Transport guide](HTTP_TRANSPORT.md)

## 8. Authentication

- `apimap auth add --target TARGET`
- `apimap auth list [--target TARGET]`
- `apimap auth show PROFILE [--target TARGET] [--json]`
- `apimap auth update PROFILE [--target TARGET] [--name NAME] [--role ROLE] [--description TEXT] [--replace-credentials]`
- `apimap auth test PROFILE [--target TARGET] --endpoint "GET /api/me" --confirm-authorized`
- `apimap auth delete PROFILE [--target TARGET] [--confirm PROFILE_UUID]`

Add and replacement use masked credential prompts. Profiles resolve by UUID or unambiguous name in the selected project. A test uses a concrete, approved GET in the profile's active target and reports only the status and interpretation or a sanitized error. Deletion confirms the exact profile UUID. [Authentication guide](AUTHENTICATION.md)

## 9. Discovery and import

Discovery:
- `apimap discover --target TARGET`
- `--mode passive|standard|extended`
- `--max-depth N`
- `--max-pages N`
- `--concurrency N`
- `--rate-limit RATE`
- `--include PATTERN`
- `--exclude PATTERN`
- `--auto-approve`
- `--dry-run`

All limits have conservative defaults and hard safety bounds. Exact defaults are implementation decisions documented in config/help.

OpenAPI:
- `apimap import openapi FILE --target TARGET`
- Accept YAML and JSON.
- Validate and show preview.
- Never treat imported URLs/servers as automatically in scope.

## 10. Endpoint inventory

- `apimap endpoint add --target TARGET --method METHOD --path PATH [--summary TEXT]`
- `apimap endpoint list [--target TARGET] [--status pending|approved|rejected]`
- `apimap endpoint show ENDPOINT_UUID`
- `apimap endpoint approve ENDPOINT_UUID`
- `apimap endpoint reject ENDPOINT_UUID [--note TEXT]`
- `apimap endpoint export --format json [--target TARGET] [--status pending|approved|rejected]`

Use the current active project or specify the global `--project` override. New endpoints are pending. Manual registration and explicit approval enforce current offline scope, and archive blocks new approvals. Export emits a JSON object with project context, endpoint metadata, and provenance. Exit code 4 indicates a scope denial. See [Endpoint inventory and OpenAPI import](ENDPOINT_INVENTORY.md).

## 11. Module catalog and assessment profiles

```sh
apimap module list
apimap module show authentication-access-comparison --format json
apimap profile list --kind builtin
apimap --project acme profile list --kind custom
apimap --project acme profile list --kind all
apimap profile show safe
apimap --project acme profile copy safe "Headers baseline"
apimap --project acme profile create --file headers.json
apimap --project acme profile show "$PROFILE_UUID" --format json
apimap --project acme profile update "$PROFILE_UUID" --file updated.json --if-revision "$REVISION"
apimap --project acme profile delete "$PROFILE_UUID"
apimap --project acme profile delete "$PROFILE_UUID" --confirm "$PROFILE_UUID" --if-revision "$REVISION"
apimap --project acme scan plan --target "$TARGET_UUID" --profile "$PROFILE_UUID" --endpoint "$ENDPOINT_UUID"
```

Module and built-in profile reads work offline without a workspace. Profile
listing defaults to `all`. Lists that include custom profiles use the current
or explicitly selected project. The `safe`, `standard`, and `thorough` presets
are immutable and currently have no selected modules. Copies are independent.
Custom profiles are selected by UUID. Presets are selected by their built-in
identifiers.

The list and show commands support `--format table|json`. JSON uses
`schema_version: 1`. Profile detail includes `profile.definition` for reuse as
a creation or replacement file and `profile.revision` for mutation. Profile
limits are requested values. Inspect effective ceilings with `scan plan`.
An incompatible stored definition remains available for inspection and repair.
Requested read output and interactive deletion review remain visible under
`--quiet`.

Updates replace the entire definition and require the current revision. Copy the
full UTC revision, including its fractional seconds. On a conflict, reopen the
profile, review the newer definition, and reapply your changes. Interactive
deletion shows the revision and requires typing the displayed UUID. Scripted
deletion requires both explicit flags shown above. Historical scans retain their
snapshots after profile deletion.

See the [definition format and examples](ASSESSMENT_FRAMEWORK.md#profiles-and-plans).

## 12. Scan

- `apimap scan run --target TARGET --scan-profile PROFILE`
- `--mode passive|active`
- `--endpoint ENDPOINT` (repeatable)
- `--module MODULE` (repeatable)
- `--exclude-module MODULE` (repeatable)
- `--auth-profile PROFILE` (repeatable)
- `--concurrency N`
- `--rate-limit RATE`
- `--timeout DURATION`
- `--max-requests N`
- `--dry-run`
- `--yes` for ordinary prompts only; never bypasses active authorization.

Active scans display target, effective scope, approved endpoint count, profile/modules, auth profile names, rate, concurrency, and request budget. Require explicit authorization confirmation.

Non-interactive active operation requires a dedicated explicit authorization acknowledgement, not generic `--yes`.

Management:
- `apimap scan list`
- `apimap scan show SCAN`
- `apimap scan pause SCAN`
- `apimap scan resume SCAN`
- `apimap scan cancel SCAN`
- `apimap scan delete SCAN`

Resume revalidates current scope and authorization context.

## 13. Findings and reports

Findings:
- `apimap findings list`
- `apimap findings show FINDING`
- `apimap findings update FINDING --status STATUS`
- `apimap findings note FINDING`
- `apimap findings export --format json`

Reports:
- `apimap report generate --scan SCAN --format html|json`
- `apimap report generate --target TARGET --scans ID1,ID2 --format html|json`
- `apimap report list`

Redaction is always enabled for credentials and known secrets. `--include-evidence` includes only sanitized evidence.

## 14. Configuration

- `apimap config show`
- `apimap config get KEY`
- `apimap config set KEY VALUE`

Precedence: CLI > target > project > global > built-in defaults. Secret material is managed only through `auth`.

## 15. Output contract

- Human-readable tables by default on terminals.
- Stable JSON schema for machine-readable output.
- JSON output must not contain terminal decoration or progress text on stdout.
- Diagnostics/progress go to stderr when JSON is written to stdout.
- Large lists support pagination.
- Errors include a concise explanation and actionable next step.
- Verbose mode may include diagnostic detail but never secrets.

## 16. Exit codes

- `0`: command completed successfully.
- `1`: general application error.
- `2`: invalid arguments or configuration.
- `3`: database unavailable/database error.
- `4`: authorization or scope violation.
- `5`: partial completion.
- `6`: cancelled.
- `7`: required dependency unavailable.

A successful scan process may contain findings and still exit 0. Finding policy evaluation is separate from execution success.

## 17. CLI acceptance criteria

- Every command has meaningful `--help`.
- Global options behave consistently.
- No secret is required in shell arguments.
- Interactive and non-interactive behavior is documented.
- JSON stdout is parseable and stable.
- `--no-color` works.
- Keyboard interruption is handled gracefully.
- Active authorization cannot be bypassed by `--yes`.
- Out-of-scope actions return exit code 4.

## Implemented passive discovery

Use apimap discover run --target TARGET --confirm-authorized, discover list, discover show RUN_UUID, discover candidates RUN_UUID, and discover candidate CANDIDATE_UUID. Repeated --method options select root, robots, sitemap, or javascript. Run supports --format json and bounded --max-resources, --max-assets, and --max-candidates. Global --project uses existing selection.

See the [passive discovery guide](PASSIVE_DISCOVERY.md).

## Controlled crawling options

The existing `discover run` accepts `--crawl`, `--validate-get`, `--max-depth` (default 2, maximum 5), `--max-pages` (default 25, maximum 100), and `--max-assets` (default 10, maximum 20). Existing `--max-resources` bounds the shared request allowance. Passive methods remain the default selection.

See the [controlled crawling guide](CONTROLLED_CRAWLING.md).

## Implemented assessment plan review

- `apimap scan plan --target TARGET_UUID (--builtin PRESET | --profile PROFILE_UUID) [--endpoint ENDPOINT_UUID] [--authentication AUTH_PROFILE_UUID] [--format table|json]`
- `apimap scan start --target TARGET_UUID (--builtin PRESET | --profile PROFILE_UUID) [--endpoint ENDPOINT_UUID] [--authentication AUTH_PROFILE_UUID] [--confirm-authorized [--plan-digest DIGEST]]`

Endpoint and authentication options can repeat. The global `--project` selects
the project. Preview is read-only. Start reviews a resolved V2 plan and defaults
the interactive prompt to No. When either input or output is redirected, start
requires `--confirm-authorized`. The optional digest binds the flag to a
previous preview. After a stale interactive review, type the displayed
`accept <first 12 digest characters>` challenge exactly, including case and
spacing. There are at most three reviews per invocation. Explicit-flag
acceptance exits on staleness. V2 plan and digest output remains visible under
`--quiet`, including with explicit-flag authorization.
Use `--legacy-v1 --confirm-authorized` for legacy V1 creation.

See the [assessment framework guide](ASSESSMENT_FRAMEWORK.md#reviewed-v2-plans).
