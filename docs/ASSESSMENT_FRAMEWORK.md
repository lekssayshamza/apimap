# Assessment framework

M8A records assessment plans and outcomes. The domain defines immutable module
declarations, project-owned profiles, scan snapshots, and lifecycle transitions.
The application builds snapshots from the catalog, approved inventory, authentication
profile UUIDs, and the controlled registry in one short transaction. The registry
starts empty. Built-in presets are immutable code definitions with empty module lists.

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
module. M8B owns execution wiring, scheduling, authorization confirmation and
revalidation, cancellation, interruption recovery, and resume.

## Module declarations

Each trusted module supplies a `ModuleDeclaration` and an async `execute` method
that accepts an `ExecutionContext`. Declarations include a module ID, version,
display metadata, supported modes and task kinds, risk ceiling compatibility,
prerequisite capabilities, options, and check keys. IDs and check keys use up to
63 lowercase ASCII alphanumeric and hyphen characters. Versions use three
numeric components with up to six digits each and no leading zeroes. Check keys
are unique within a declaration. Options are boolean switches or integers with
explicit bounds. The registry resolves defaults and rejects unexpected options
and incompatible module selections.

The HTTP interface takes a concrete, approved endpoint UUID and an optional
selected authentication UUID. The future adapter must enforce task scope,
recheck target and endpoint policy, meter requests and return safe response
metadata. Authentication uses a target-bound reference. The interface has no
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

| Preset | Mode | Maximum risk | Requests | Concurrency |
| --- | --- | --- | ---: | ---: |
| `safe` | Passive | Low | 25 | 1 |
| `standard` | Passive | Low | 100 | 4 |
| `thorough` | Active | Moderate | 500 | 8 |

The service creates a scan from exactly one profile and explicitly supplied
endpoint and authentication UUIDs. Endpoints must belong to the selected target,
have current approval, and still be in scope. Authentication profiles must belong
to the same target. These selections default to empty. Active plans require
an explicit acknowledgment at creation. The application uses the project lock
to read a consistent target, effective scope, and profile selection, then commits
a bounded plan and authorization context. The profile UUID in the snapshot is
historical. The live optional profile reference is cleared on deletion.

## Lifecycle and identity

Scans advance from `created` to `queued` to `running` to `completed`.
Creation, queueing, and running can end in failure or cancellation. A queued or
running scan can be marked interrupted. Terminal states allow no transitions.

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
HTTP status provide the current diagnostic detail. Evidence, reporting, real
assessment modules, and scheduler behavior are future work.
