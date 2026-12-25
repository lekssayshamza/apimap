# Assessment framework

M8A records assessment plans and outcomes. The domain defines immutable module
declarations, project-owned profiles, scan snapshots, and lifecycle transitions.
The application builds snapshots from the catalog, approved inventory, authentication
profile UUIDs, and the controlled registry in one short transaction. The registry
explicitly includes HTTP Methods and Security Headers and Authentication Access
Comparison. Built-in presets are immutable code definitions with empty module lists.

The database uses four tables on the existing catalog metadata. Composite foreign
keys bind scans to targets, tasks to scans and optional endpoints, and checks to
tasks and their module version. A removed custom profile clears the scan's live
reference while the historical profile snapshot remains. Task keys combine module
ID, version and endpoint UUID or the explicit target marker. Check identity is the
task UUID and the check key declared in the scan snapshot.

Modules receive a read-only projection of target, scope, endpoints, and configuration.
The execution contract offers bounded HTTP access through an endpoint-specific port,
opaque authentication references, a budget and cancellation signal, and a result
collector. Persistence, credential loading, and transport policy stay outside the
module. M8B implements execution wiring, scheduling, authorization confirmation,
revalidation, cancellation, interruption recovery, and resume.

## Module declarations

Each trusted module supplies a `ModuleDeclaration` and an async `execute` method
that accepts an `ExecutionContext`. Declarations include a module ID, version,
display metadata, supported modes and task kinds, risk ceiling compatibility,
prerequisite capabilities, options, and check keys. IDs and check keys use up to
63 lowercase ASCII alphanumeric and hyphen characters. Versions use three
numeric components with up to six digits each and no leading zeroes. Check keys
are unique within a declaration. Options are boolean switches, integers with explicit bounds, or bounded UUID
endpoint selections checked against the scan snapshot. The registry resolves defaults and rejects unexpected options
and incompatible module selections.

Declarations may set `max_authentication_profiles` from 1 to 16 only with the
selected-authentication capability. That capability requires at least one selected
profile; a maximum of one requires exactly one. Scan creation validates the count
and pins the limit and capability-derived `requires_authentication` boolean alongside
the selected UUIDs. A true prerequisite requires references even without a maximum.
Execution and resume revalidate both properties. A historical missing prerequisite
pin is treated as false solely for an in-memory comparison; it is never inferred
from the live declaration. Current declarations still validate selected references,
and a newly required prerequisite rejects legacy plans even with authentication IDs.
Stored history is preserved. New true and false pins
make later capability changes detectable through snapshot equality.
Modules without a limit retain their existing authentication selection behavior.

The HTTP interface takes a concrete, approved endpoint UUID and an optional
selected authentication UUID. The execution adapter enforces task scope,
rechecks target and endpoint policy, meters requests and returns safe response
metadata, including a redirect boolean without redirect URLs. Authentication uses
a target-bound reference. The interface has no
method for credential access. The collector accepts a declared check key,
a typed result and outcome, and its timestamps. Built-in modules are trusted
Python code and run in process.

## Profiles and plans

Use the `Assessment` application service to create profiles from a
`ProfileDefinition` or copy a preset. It supports profile lookup, listing,
replacement, and deletion within the workspace-selected project or an explicit
project override. Profile updates replace the full definition. Copies have their
own UUID and configuration. Profile names follow the catalog's trimming, Unicode
normalization, and control-character rules. Profiles may share names across
projects or match a preset name because the service selects custom profiles by
UUID and presets by code-defined name.

Use `apimap module list` and `apimap module show MODULE_ID` to inspect the
installed catalog. Module details include option types, defaults and bounds,
ordered checks, authentication requirements, and the checked execution contract
fingerprint. The fingerprint identifies the declaration contract. A module
whose implementation declaration disagrees with the registered contract is
reported as unavailable. These reads and built-in profile reads work offline.

Create a project-owned profile with
`apimap --project acme profile create --file headers.json`. Profile files are
UTF-8 JSON with a 256 KiB input limit. Duplicate members, non-integer numeric
forms, unknown fields, and invalid module options are rejected. The file
contains the full replacement definition when used with `profile update`.
For example, `headers.json` can contain:

```json
{
  "name": "Headers baseline",
  "description": "Inspect methods and response headers on selected approved endpoints.",
  "settings": {
    "mode": "passive",
    "max_risk": 1,
    "modules": [
      {"module_id": "http-methods-security-headers", "configuration": []}
    ],
    "limits": {
      "request_budget": 25,
      "task_request_budget": 4,
      "max_concurrency": 1
    }
  }
}
```

Risk values are `1` for low and `2` for moderate. An empty module selection
is valid. Omitted module options use their declared defaults. Profile writes
check the registry contract, mode, risk, and options. Authentication requirements
and limits come from those declarations. Actual authentication selections,
endpoint ownership, approval, and effective scope are evaluated when resolving
a scan plan. Keep credentials out of profile files, including free-text names
and descriptions.

`profile show --format json` exposes the stored definition separately from its
current declaration compatibility. Extract `profile.definition` to start a
replacement and use the exact `profile.revision` with `--if-revision`.
Updates and deletion check the revision under the exclusive project lock.
A change during review rejects the stale mutation. Reopen the profile before
trying again. Interactive deletion collects UUID confirmation outside the
transaction. Scripted deletion requires the UUID and expected revision.

| Preset | Mode | Maximum risk | Requests | Concurrency |
| --- | --- | --- | ---: | ---: |
| `safe` | Passive | Low | 25 | 1 |
| `standard` | Passive | Low | 100 | 4 |
| `thorough` | Active | Moderate | 500 | 8 |

All three presets start with no modules selected. The limits in this table
are requested values. Use `scan plan` with a custom profile UUID or built-in
name to review the effective limits and eligible work for a target.

The service creates a scan from exactly one profile and explicitly supplied
endpoint and authentication UUIDs. Endpoints must belong to the selected target,
have current approval, and still be in scope. Authentication profiles must belong
to the same target. These selections default to empty. Active plans require
an explicit acknowledgment at creation. The application uses the project lock
to read a consistent target, effective scope, and profile selection, then commits
a bounded plan and authorization context. The profile UUID in the snapshot is
historical. The live optional profile reference is cleared on deletion.

### Reviewed V2 plans

The application API separates `resolve_plan()` from `create_scan_from_plan()`.
Resolution reads current references under a shared project lock and returns a
frozen `ResolvedPlan`. The review interval holds no transaction. Acceptance
requires the confirmed digest and an active-mode acknowledgment when applicable.
It compares the reviewed plan against current references under the exclusive
project lock and writes the original plan and its receipt in one transaction.
Resolve and review again if acceptance reports a stale plan.

The digest covers project and target UUIDs, the exact effective scope, profile
provenance and resolved settings, approved routes, authentication methods and
revisions, checked module contracts, and execution ceilings. The effective scope
configuration itself identifies the scope used in the plan. The requested
settings remain visible alongside the effective concurrency and HTTP limits.
The receipt qualifies how the plan was confirmed and records its digest and
acceptance time. Current scope, authorization, and lease ownership still govern
execution. The CLI uses V2 by default. The original `create_scan()` API and
`scan start --legacy-v1 --confirm-authorized` retain V1 creation.

`scan plan` previews the resolved plan without sending HTTP requests or creating
a scan, task, or acceptance receipt. Supply the same target, preset or profile,
and repeated endpoint and authentication UUID options to `scan plan` and
`scan start`. The preview shows which approved routes are eligible for
assessment HTTP, which module tasks are planned, and the requested limits next
to the ceilings that govern execution. For example, the `thorough` preset
requests eight workers and its V2 ceiling is four. The built-in presets select
no modules. Approved routes that lack a concrete GET may produce skipped
observations where a module schedules a task for them.

With terminal input and output, `scan start` shows the V2 plan and digest,
then asks for authorization. The initial prompt defaults to No and accepts
`y` or `yes`. If acceptance finds the reviewed plan is stale, the previous
confirmation expires. The CLI shows the replacement plan and its digest and
requires `accept <first 12 digest characters>` exactly as displayed, including
case and spacing, followed by Enter. Empty, invalid, and interrupted input stop
the command before acceptance. An invocation allows up to three reviews.

For automation, pass `--confirm-authorized`. To bind authorization to a digest
from an earlier preview, also pass `--plan-digest DIGEST`. A mismatch or a stale
plan stops the command. Automation must resolve and review a new plan before
retrying. `--quiet` still shows the V2 plan and digest during preview and
acceptance, including when using `--confirm-authorized`. It suppresses routine
scan status messages.

Use `scan plan --format json` for a deterministic document containing
`schema_version`, `plan_digest`, and `plan`. The nested
`plan.configuration.format_version` is the snapshot version. Authentication
references contain UUIDs, methods, and revisions. Treat hostnames and routes as
internal assessment data when sharing previews.

## Lifecycle and identity

Scans advance from `created` to `queued` to `running` to `completed`.
Creation, queueing, and running can end in failure or cancellation. A queued or
running scan can be marked interrupted. Interrupted scans have an explicit resume
operation. Completed, failed, and cancelled scans remain terminal.

A pending task can start or be skipped. A running task can complete, fail, or be
skipped. It increments its attempt count when it starts. The service only starts
or changes tasks in a running scan. The task key is
`<module-id>@<version>:endpoint:<endpoint-uuid>` or `<module-id>@<version>:target`.
Task UUIDs are record handles. Repeating a creation with the same scan and task
key returns the persisted task.

New check outcomes require a running scan and task. The task UUID and pinned check
key identify the outcome. An exact repeat returns the original record even after
completion, and a conflicting repeat is rejected. Check outcomes are
`passed`, `finding`, `inconclusive`, `skipped`, or `error`. Finding outcomes
require separate severity and confidence values. A fixed reason code and optional
HTTP status provide the current diagnostic detail. Evidence, reporting, and real
assessment modules are future work.

## Execution and recovery

M8B adds the foreground `AssessmentExecutor` application service and the `scan`
CLI group. Execution resolves the exact pinned module version, check declaration,
task kinds, and validated configuration. An empty preset completes with zero tasks.
A fixed number of asyncio workers consumes tasks in stable task-key order.
V1 concurrency is the smaller of the snapshot limit and invocation limit. V2
uses its accepted concurrency ceiling and rejects an invocation that cannot
honor it. Each
module runs outside database transactions. The collector holds at most one
observation per declared check and flushes observations during module execution.
Unexpected module exceptions produce a fixed internal task failure code.

Each scan has one PostgreSQL execution-control row. Acquisition locks the parent
scan and creates or replaces an available lease in the same transaction.
The lease stores an owner UUID, acquisition, heartbeat, and expiry timestamps.
Every execution mutation checks that token and expiry under the same parent lock.
M8A mutation methods also enforce the token once execution control exists.
The database clock decides lease validity. Defaults are a 30-second lease and
a heartbeat every five seconds. ExecutionOptions permits bounded alternatives.
A failed heartbeat cancels workers. The stale owner cannot write or release
a replacement owner's lease.

Authorization expires 24 hours after scan creation. Revocation is persisted
separately from the immutable snapshot. Startup, resume, each task admission,
and each HTTP admission validate live ownership, active project and target,
authorization expiry and revocation, exact effective scope, approved endpoint
UUIDs, authentication references, and pinned modules. Any scope change requires
a new authorized scan. CLI resume requires `--confirm-authorized`. The original
scope and authorization snapshots remain historical.

V2 also checks the receipt and exact route identities, module contracts, and
authentication method and revision. The executor checks these before credential
decryption and HTTP admission, after the exchange, and before writing results or
completing work. A hop admitted before a concurrent policy change can already be
in flight. The executor discards its result if policy changed before the next
validation boundary. Editing an assessment profile after acceptance leaves the
accepted settings intact. Editing an authentication profile invalidates its V2
references. Historical V1 execution uses the frozen descriptors for released
M9A and M9B module versions. Scans with unknown historical contracts remain
readable.

The HTTP capability accepts selected endpoint UUIDs and selected authentication
references. The executor supports concrete GET and OPTIONS requests through the existing transport,
with original-origin redirects, current scope checks, DNS and destination
validation, TLS, bounded responses, and credential forwarding rules.
Authentication capability and selected target ownership are checked before
credentials are loaded privately by the application. Module contexts expose
references and safe status metadata.

Request budgets count admission reservations for individual HTTP hops, including
redirects. They exclude DNS packets, TLS traffic, and response bytes. Reservations
commit before network activity and survive failures and resume. A crash after
reservation can consume allowance without sending a request. Both scan and task
counters are checked atomically under the parent lock. Task request limits default
to 25 for existing snapshots and are captured for newly created profiles.
The context budget is advisory between admissions, and PostgreSQL admission is
authoritative. A shared semaphore bounds HTTP calls across modules. A scan-wide admission pacer
limits HTTP hops to four per second in addition to transport controls.

Cancellation is a persisted request. The heartbeat and admission paths observe
it, stop new work, cancel running coroutines, and settle unfinished tasks as skipped.
The scan becomes cancelled and the current owner releases its lease. Cancellation
of the executor coroutine records cancellation and propagates CancelledError.
An idle scan can be cancelled directly. Cancellation of an already admitted
request cannot retract bytes already transmitted.

An available lease on a running or queued scan permits explicit `resume`.
Recovery records interruption, preserves completed, failed, and skipped tasks,
and recovers only running tasks. Attempts below 16 become pending while keeping
their count and first start timestamp. Attempt 16 becomes failed. Resume uses an
explicit domain operation on interrupted scans and continues the original limits.
Completed and cancelled scans reject resume. Persisted checks remain unique and
are exposed through `completed_check_keys` in the module context. Repeated
collector submissions for these keys retain the original observation.
A module resuming partially completed task work must use those keys to avoid
repeating its own HTTP work. External HTTP side effects cannot be made exactly-once.

Examples use project and resource UUIDs from the catalog.

```sh
apimap --project example scan plan --target TARGET_UUID --builtin safe
apimap --project example scan plan --target TARGET_UUID --builtin safe --format json
apimap --project example scan start --target TARGET_UUID --builtin safe
apimap --project example scan start --target TARGET_UUID --builtin safe --confirm-authorized --plan-digest DIGEST
apimap --project example scan status TARGET_UUID SCAN_UUID
apimap --project example scan cancel TARGET_UUID SCAN_UUID
apimap --project example scan resume TARGET_UUID SCAN_UUID --confirm-authorized
apimap --project example scan revoke TARGET_UUID SCAN_UUID
```

Modules remain trusted built-in Python. Cooperative cancellation and independent
heartbeats require modules to yield to asyncio. Blocking or cancellation-resistant
module code can delay shutdown. Execution performs no automatic task retries
after ordinary module failure. Reporting, evidence storage, and further assessment
modules remain future milestones.

## First built-in module

M9A introduces HTTP Methods and Security Headers with six stable endpoint checks.
Custom profiles select `http-methods-security-headers` explicitly. Built-in presets
keep their existing empty selections. The result contract now permits fixed
safe diagnostic and remediation values and bounded standardized method evidence.
See the [module guide](HTTP_CONFIGURATION_ASSESSMENT.md) for selection, request
semantics, interpretation limits, and PostgreSQL constraint migration details.

M9B adds `authentication-access-comparison` for active, low-risk endpoint tasks.
It sends anonymous GET then GET with exactly one selected authentication profile.
Only direct anonymous 401/403 followed by direct authenticated 2xx passes; all other
completed comparisons, including any redirected exchange, are inconclusive.
It never emits findings. Both final statuses and fixed
explanations use the existing bounded result contract. See the
[comparison guide](AUTHENTICATION_ACCESS_COMPARISON.md).
