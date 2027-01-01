# Architecture

Wepwawet is one Go binary with four roles, three remote identity surfaces, and a
central value-free state machine. The durable architecture is the boundary
between those responsibilities, not the current number or names of packages.

## Runtime roles

```text
repository CI ── bearer ──> repository API ─┐
owner browser ── passkey ─> owner cockpit   │
operator CLI ─────────────> central store   │
                                            ├─ desired + operations + readback
system target <── outbound mTLS poll ───────┤
user executor <─ outbound mTLS poll ────────┘
```

- **Server** fetches and validates repository-owned inputs, exposes repository
  and machine endpoints, serves the owner cockpit and repository-scoped agent views, and owns central
  transitions and background provider reconciliation.
- **Operator CLI** is the local composition root. It wires concrete forge,
  authority, DNS, registry, machine, and platform adapters. Unit activation
  crosses a shared application module that prepares bindings, reconciles
  credentials and queues the unit or provider-first fleet operation.
- **System target** executes the closed set of machine-authority operations for
  units, routes, grants, databases, backups, and registry authentication.
- **User executor** executes the smaller closed set of host-application,
  agent-configuration, and ordinary user-configuration operations inside its
  enrolled OS subject. Declarative application packages live in
  `internal/apppackage`; selection is file-only by default, with opt-in Linux and macOS
  updates invoking the verified package restart executable. A declared
  host-application unit also gives it that unit's lifecycle and health readback.
  The service is an instance of a root-owned systemd template, because only the
  system manager can enforce its loopback-only filter.

Targets and executors open no inbound listener. They authenticate with exact
mTLS URI identity, long-poll work, and journal operation and step identity
before reporting sanitized results.

## Public interfaces

The repository, machine and owner browser surfaces use separate authority:

- repository bearer capabilities authorize exact bound repositories to
  preflight or submit revisions, publish or report artifacts, and read only
  value-free views inside their exact repository/deployment scope;
- machine mTLS identity authorizes a target or executor to poll only its lane,
  report observations and results, renew identity, and request constrained
  certificates or artifacts;
- owner WebAuthn establishes a revocable browser session for fleet diagnosis
  and reviewed fleet and infrastructure actions. It does not authenticate repository or machine
  endpoints. Browser writes also require the session's CSRF token and origin.

Keep identity and role checks at the handler boundary. Sharing a server process
does not make an endpoint valid for another surface.

The cockpit uses `html/template` over closed projections. `ownerauth` owns
WebAuthn verification and sessions; `operatoraction` owns reviews and durable
submissions. Review captures a relevant input guard without activation
preparation. Execution persists one submission before external preparation,
then rechecks its guard and links the operation or fleet run in the queue
transaction. Repeated submissions return that identity. Startup marks only
unlinked interrupted preparation failed; it never repeats external work.
CLI and browser reuse activation, installation resolution and backup services.
Infrastructure actions use nosop on the enrolled operator executor. Only the
operation name, exact revision, mode and public inputs cross the queue. The
controller obtains the commands from its own checkout. Completed CLI
observations cannot enqueue work or complete a cockpit operation.
A granted deployment enters the same queue through `/api/v1/checks/{id}`,
limited to `check` and `verify` unless a separate grant pins one `apply` to its
operation, catalog revision and host. The store decides the grant, request
identity and queue entry in one transaction, and checks the grant again when the
executor claims the step. For an `apply` it also checks the catalog again.

## State and execution flow

```text
exact repository input
  -> strict parser and semantic validation
  -> atomic desired-state transition in the central store
  -> explicit lifecycle command
  -> deterministic, value-free compilation
  -> durable typed operation and ordered steps
  -> exact target or executor claims work
  -> local journal deduplicates execution
  -> sanitized result returns
  -> central finalization and readback
```

Revision acceptance and ordinary unit activation are separate. The accepted
document establishes desired declarations. Activation compiles one unit and
queues typed work. A Compose unit runs wholly on the system target. A
host-application unit first runs on its user executor; only its successful
readiness report idempotently hands the route to the system target. After
target execution, the machine/store boundary verifies the result and finalizes
shared state such as live SHA, route/DNS state, or grant information.

The platform plane follows a parallel shape: strict `platform.yaml`, resource
projection, read-only inspection and plan, resumable persisted apply steps,
compiled adapter mutation, observation, and binding completion. Operator
mutations and background host reconciliation hold one process-shared execution
lock across provider calls. A concurrent command refuses; process exit releases
the lock while the durable operation remains resumable.

Generic artifacts and user installations use the executor lane. The control
plane chooses an immutable digest, the executor materializes and selects it,
and central readback records the observation; application restart remains with
the application's existing owner. The explicit host-application unit contract
is the exception: Wepwawet owns its service end to end.

Observation has two additional flows that never become desired-state
authority. Targets periodically evaluate the activation readiness predicate
without mutating Compose and report current health only for the exact live SHA.
A target observes on a lane of its own: the read-only observer owns every fact
its heartbeat carries and collects each one immediately before sending it,
while the step lane keeps executing one mutation at a time. A backup read-back
mutates nothing the target runs, so it has a lane beside that one.
Server background reconcilers derive availability and analytics provider
resources from accepted/live state, store sanitized receipts or problems, and
retry independently from revision acceptance and activation.

## Persistence

The central `internal/store` SQLite database is authoritative for repository
and deployment identity, desired declarations, queued operations, live and
observed projections, current health, availability and analytics readback,
installation selection, registry state, and platform bindings. Embedded
ordered migrations define the persisted contract. Store methods own
transaction and lifecycle invariants, not just SQL access.

Target and executor journals are local execution memory. They prevent a
redelivered terminal step from repeating a mutation and retain local runtime
allocation or installation observations. They are not alternate desired-state
stores.

## Value and authority boundaries

Strict documents, the central store, target bundles, operation metadata, logs,
and readback carry identities, immutable digests, ownership, generations,
leases, and constrained references, not secret values. Values remain behind
the configured authority or the target-side delivery boundary that needs them.

External systems sit behind focused modules: forge, secret authority, DNS,
registry, IAM, blob, backup policy, availability, and analytics. The platform
plane uses a compiled `Adapter` interface; providers are wired into the binary
rather than loaded as plugins.

## Stable invariants

- Fetch and validate exact source revisions and artifacts server-side.
- Reject unknown or unsupported strict-contract declarations.
- Keep desired, operation, live, and observed facts distinct.
- Queue typed operations; never ship a general remote shell command.
- Dispatch a closed operation set for each execution role.
- Journal before treating redelivery as safe, and give every delivered step a
  terminal local outcome: a step that can never succeed fails durably rather
  than holding its lane open.
- Prove lane ownership before a reported result changes any central state.
- Keep central state, payloads, logs, and status value-free.
- Keep scoped views inside the authenticated repository relationship and omit
  operation payloads and results.
- Record observational provider failure as sanitized readback; do not make it
  an implicit acceptance or activation gate.
- Preserve immutable identity and digest bindings.
- Retire before purge and require exact confirmation for destructive cleanup.
- Keep platform plan non-mutating and apply resumable; close an interrupted
  operation only through an explicit confirmed command that reads its
  providers back first.
- Repair forward after correcting desired input or prerequisites.

The current file split, helper names, migration count, CLI parser choice, and
adapter source-file placement are incidental. Architecture prose should not
need changing when those details move without changing a boundary.
