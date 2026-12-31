# Unit lifecycle

A unit moves through separate desired, operation, and live states. Accepting a
deployment revision records desired state; the server automatically activates
real changes to active, unfrozen units. Every runtime transition is durable:

```text
desired active
    | automatic delivery or unit activate
    v
queued/running activation ---- success ----> live
    | failure                                  |
    +---- desired stays active; live clears ---+

commit state: retired
    | unit retire
    v
retired
    | unit purge --confirm <deployment>/<unit>
    v
purged ---- later accepted revision may remove the declaration
```

When the machine is permanently gone, [`unit abandon`](#abandon-a-unit-on-a-removed-host)
replaces the last two steps.

Read the [operating model](model.md) first. A desired SHA, a queued operation,
and a live SHA answer different questions.

## Automatic delivery

The server evaluates accepted units as soon as a revision is accepted or an
operation ends, and every minute besides, including existing pending changes
after a server upgrade. It compares the resolved image/configuration,
routes, relevant shared declarations and delivered static secret generations.
Metadata-only commits, sibling inputs, installations and monitor settings do
not restart an unchanged unit. Its live SHA remains the revision that actually
completed activation; diagnostics compare effective inputs instead of requiring
every unit to have the deployment's latest Git SHA.

Delivery selects the newest accepted inputs before queueing and runs one unit
per deployment at a time. Existing target/executor and fleet operations finish
first. Installation operations (`installation.select`, `agent.reconcile`,
`user-configuration.reconcile`, `installation.purge`,
`installation-secrets.materialize` and `installation-secrets.remove`) reserve
only their execution lane; one waiting on an offline executor does not block
an independent unit.
For a busy delivery boundary, `problems` names the blocking operation and
target/executor, or the shared fleet run. An offline boundary or a required
provider without healthy, idle live state or pending upgrade defers work.
Preparation failures remain visible
and may be retried.

A terminal activation failure stops automatic delivery for that deployment
while those failed inputs remain desired, including after a server restart or
a metadata-only commit. Corrected inputs or an explicit activation can resume
forward delivery. There is no automatic rollback, retirement, purge, restore,
platform apply or repair based solely on degraded health. Readiness still has
the limits described below: an unsuccessful upgrade may leave changed runtime
or data behind.

If an older accepted document cannot pass the current schema, its retained
image pins can still prove an image change. Otherwise comparison is reported
as unavailable and needs inspection before an explicit activation; the server
never records an unproved metadata-only revision as live.

## Activate a desired unit

Use the exact flags reported by `wepwawet unit <subcommand> --help` for the installed build.
The current command identifies one declared unit by deployment and unit name.
It queues work and returns the operation identity; by default it does not wait
for target readiness. `--wait [--timeout <duration>]` blocks on the whole
activation instead — every fleet participant, and both halves of a
host-application unit — and exits nonzero on failure or an expired bound
without cancelling anything. See [operation readback](operations.md) for what
the wait reports and for reading the same identity back later.

Activation is admitted only when:

- the latest accepted document declares the unit `active`;
- the unit has no declared version freeze;
- the unit still has its immutable target placement;
- a Compose unit's target has `compose`, or a host-application unit's target
  has `caddy` and its named `user/linux` executor has `host-application`;
- the exact desired `deployment.yaml` can still be fetched and compiled;
- every route or publication has the target capability and public-address
  prerequisites it needs;
- listener, service-grant, backup, IAM, database, and secret prerequisites can
  be resolved without putting a secret value in central work;
- the target lane is not occupied by other queued or running work.

Compilation uses the exact desired revision, not a working tree or a later
branch head. It produces the unit-specific Compose and resource bundle that
the target will execute. If a prerequisite has changed since revision
acceptance, activation can fail before any operation is queued. Fix that
prerequisite and repeat the same explicit activation. Service grants are
reconciled from the accepted consumer bindings against current provider
placement before compilation resolves endpoint wiring; a retired per-unit
provider can therefore be replaced by the remaining shared provider without
changing the consumer revision.

A [version freeze](deployment-contract.md#frozen-versions) deliberately retains
an already-live revision while other units may advance. Explicit activation
refuses the frozen unit before credential preparation. Accept a change removing
the freeze before upgrading or retiring it. Credential maintenance can continue
on the frozen revision. Removing the freeze makes pending effective changes
eligible for automatic delivery; adding one never restarts the unit.

For a host-application unit, activation is two typed operations. The user
executor fetches and verifies the exact raw executable, atomically selects it,
restarts its loopback-only systemd service, and proves the declared loopback
healthcheck. Only that successful result creates the system-target route
operation. Caddy then publishes the exact host and optional wildcard sibling;
central promotes the live SHA only after that operation, DNS finalization and
any public-route TLS recovery succeed. Retirement follows the same boundary in
reverse: stop the service, withdraw the target route, then mark the unit
retired. Purge removes the retained executable tree on the executor.

The executor starts its activated host applications whenever it starts, which
is also how they return after a reboot. A service stopped by hand stays stopped
only until then; retire the unit to stop it for good.

### Undeliverable structured imports

The server rejects an activation containing unresolved structured secret parts
before reading authority values or delivering the payload to a target. The
operation becomes `failed` and releases its lane. Authority outages on valid
bindings remain retryable. The normal failure bookkeeping clears the unit's
live/current-health projection; this pre-delivery rejection does not stop or
restart its containers.

After updating the server, an already-claimed malformed payload is rejected on
the next target poll. Read `operation show <id>` (or `operation wait <id>`) to
confirm failure, then run `unit activate --deployment <deployment> --unit <unit>
--wait` to compile current desired state into a new operation. Diagnose this
pre-delivery failure in the server log. No authority value adoption, database
edit, or cancellation command is needed.

### Secret-value boundary

The queued activation payload contains secret identities, generations, and
constrained references, but no secret values. When the enrolled target polls
its exact operation, Wepwawet resolves and delivers the material needed by
that target. Do not copy secret values into a deployment document or attempt
to repair an operation payload by hand.

## Ordinary and fleet activation

An ordinary unit activation queues one typed `unit.activate` operation on its
target lane.

A cross-target service grant needs provider-side connectivity before its
consumer can use it. Wepwawet therefore records one durable fleet run with an
ordered participant list:

```text
provider activation(s), in order -> consumer activation
```

Only the first provider is queued initially. Each successful participant
queues the next one. The consumer cannot activate until every provider has
applied its side. `status` reports the fleet run and every participant's role,
target, operation, and state.

If a participant fails, the run becomes `failed`, no later participant is
queued, and Wepwawet does not roll earlier providers back. `operation show
<run-id>` reports the ordered participants and which one stopped. There is no
command that resumes that run in place. Correct the reported failure and invoke the
consumer activation again; that explicit request compiles current desired
state and creates a new run. The failed run remains in status as history.

While an activating fleet run still has pending or queued participants,
Wepwawet blocks a new desired revision that could invalidate its value-free
grant snapshot.

## What the target does

The target validates the bundle and its local prerequisites again before
mutation. It refuses a Compose project or durable volume whose ownership does
not match the unit. It then reconciles the unit toward the exact desired SHA:

1. withdraw routes or publications dropped by the new bundle;
2. allocate target-local listeners and materialize constrained runtime
   resources;
3. bring up the Compose project;
4. wait for every service's applicable readiness condition;
5. reconcile routes, publications, grants, databases, IAM, and backup
   schedules needed by the activated unit;
6. report a value-free result to the control plane.

Readiness is evaluated by service role:

| Service class | Required result |
|---|---|
| one-shot service depended on through `service_completed_successfully` | exits successfully |
| service with a Compose healthcheck | becomes healthy |
| other long-lived service | is running |

While a service starts, Docker runs its healthcheck every two seconds, for up
to 90 seconds or until it first succeeds. After that the declared `interval`
applies. A service that declares its own `start_interval`, a `start_period` of
at least 90 seconds or an `interval` of at most five seconds keeps its settings.

A non-one-shot service that exits is not ready, even when it exits with code
zero. The current build waits up to 90 seconds, polling every 500 milliseconds.
Those timings are implementation facts, not a stability guarantee; use the
installed build as authority if they change.

The unit's live SHA names the successful activation of the whole graph.
Each Compose service keeps the `com.wepwawet.desired_sha` label of the
revision that supplied its configuration. Changing one image, environment,
mount or published port therefore leaves unrelated containers running.
A service sharing another container's namespace follows its replacement.
Compose also honors `depends_on` restart rules and runs one-shot dependencies
during `up`. See the [plan output](repositories-revisions-and-delivery.md#scoped-views-and-exact-revision-impact)
for the expected interruption.

Secret generations and file mounts are scoped to their consuming services.
An older container can retain a project-wide generation label while its
own entries still match. A changed generation replaces the consumer even
when the unit SHA stays the same. Repeating an already healthy activation
reuses the running project and reconciles surrounding owned resources.
Each CLI invocation still queues a durable operation.

## Completion and live state

Target success is not the final state boundary. Wepwawet first finalizes
central route, DNS, listener, publication, database, and service-grant state.
For public HTTP routes, the target then completes bounded DNS identity and
trusted local TLS observation for every canonical name and alias. Only after
these boundaries succeed does Wepwawet complete the operation and promote the
unit's live SHA and live secret generations.

The target journals completed work. If central finalization fails after the
target succeeded, redelivery returns the journaled result instead of repeating
the target mutation, and Wepwawet retries finalization. During that interval,
runtime may be ready while the central operation is still non-terminal.

Public TLS recovery keeps its deadline and at most one graceful Caddy reload
intent in that same receipt. Target shutdown resumes observation without
repeating Compose or restarting a host application. An exhausted two-minute
budget fails the activation and clears live SHA; the prepared route/DNS state
remains for forward repair. Local TLS observation does not prove external
forwarding reachability; see the routes reference for the exact boundary.

After success, verify both:

- the operation reached `succeeded`;
- unit status reports the expected live SHA and relevant resource readback.

Do not infer success from the desired SHA or from containers that merely exist.

## Docker image cache maintenance

The target daemon keeps images referenced by every Docker container, including
stopped and successful one-shot containers. After a successful activation and
every six hours while idle, it removes unreferenced images from the host's
Docker engine. A daemon restart starts a fresh six-hour timer. The pass never
removes containers, volumes, networks, build cache, registry content, or recovery
material. It waits behind an open target journal step and rechecks all container
references immediately before each removal. Multiple tags and digest references
are removed individually without `--force`; Docker's ordinary container conflict
checks remain enabled. The isolated OneDev engine has its own cache policy.

```text
wepwawet target image-gc --id <target> --wait
wepwawet target image-gc --id <target> --mode apply --confirm <target> --wait
wepwawet operation show <operation-id>
```

Preview is the read-only default; apply requires the exact target identity.
Both queue a typed operation in the target's normal lane. Apply inventories
again, so preview is a snapshot rather than a reservation. `operation show`,
`operation wait`, and the latest operation in `target status` expose the same
structured receipt, including partial success when a later removal fails.

`candidate_bytes_upper_bound` sums candidate image sizes and may count shared
layers more than once. `reclaimed_bytes` with `measurement: filesystem-net`
reports the measured net decrease in allocated filesystem bytes during apply,
clamped to zero. The managed engine's Docker data root and standard
`/var/lib/containerd` storage are measured once per distinct filesystem; other
service writes on those filesystems can affect this number. An unavailable
measurement stays null, and preview never claims bytes were reclaimed. Large
receipts mark truncated detail while preserving complete counts and totals.

Automatic cleanup is bounded to two minutes. Failure is logged and retried on
a later activation or periodic pass; the activation's successful receipt is
already recorded and reported before cleanup starts. Operator failures keep
removed identities and any available measurement in their terminal receipt.

## Host application revisions and image pins

A user executor keeps a host application's selected revision, any revision a
process still runs and the newest fallback. It removes older revisions it
materialized after each healthy activation that selects a new revision, on
start and every six hours.

A revision pins container images by embedding their exact
`repository@sha256:<digest>` references, as Tet's launcher pins its app and
desktop. Only a healthy activation that selects a new revision removes a
revision that pins images. It first releases each pinned image, resolved
through Podman's own lookup on the executor user's rootless API at
`/run/user/<uid>/podman/podman.sock`, that no remaining revision's pin
resolves to. An operator preloads a revision's images just before activating
it, so the newly selected revision protects any image it reuses from a
superseded release. Periodic passes and repeated activation of the same
revision release nothing and leave such revisions for the next promotion, so
preload only the revision about to be activated. A revision without pins is
removed without Podman, and nothing else in the store is touched.

Removal untags only tags a superseded launcher left on that exact image and
then removes it by ID without `--force`. Podman refuses an image any running
or stopped container uses, which keeps its UID-mapped layers too. The
revision then stays for a later promotion, as it does while the API is
unavailable; an absent socket is never read as an empty store. While a
selected, running or fallback revision embeds no readable pin, a revision
whose pinned image is still present also stays, because their shared images
could not be told apart. Results appear in the executor journal as
`superseded host application image released` or `host service retention
incomplete`.

During a rolling upgrade the controller waits for an authenticated target
heartbeat advertising `service_revisions` before it queues an activation that
would retain a service from a different revision. The socket-activated backup
broker runs the same installed binary as the target.

## Current health after activation

Live SHA records the last successfully finalized activation. Current health is
a separate, non-mutating observation of whether that live unit still satisfies
the same service-readiness predicate.

Every 30 seconds the target inspects all materialized units without changing
Compose. A successful activation writes a value-free health definition only
after readiness passes. It records the unit SHA, service revisions, exact
container IDs, images and readiness roles. Earlier records use the unit SHA
for every service. A unit without a record falls back to its owned Compose
document until it activates again. Each authenticated heartbeat
reports service status and sanitized reasons; raw Docker health output never
enters central state.

Heartbeat and inspection run on the target's own lane, independent of the
operation it is executing. A step that occupies the target for hours, such as
a backup capture or readback, neither pauses its heartbeat nor freezes its unit
health, and every heartbeat carries an inspection taken immediately before it
was sent. The target still executes one mutation at a time: work delivered
during a long step is queued rather than skipped, and runs when that step ends.
A backup read-back is not a mutation and runs beside them; see
[Read-back](backups-and-restore.md#read-back) for what it does exclude.

Wepwawet records a report only when it comes from the unit's exact target and
names its current live SHA. Status distinguishes:

| Current health | Meaning |
|---|---|
| `healthy` | Every service still satisfies its activation readiness class. |
| `degraded` | At least one service is stopped, unhealthy, exited incorrectly, uninspectable, or no longer carries the reported live SHA. |
| `stale` | The target is connected but has not supplied a current unit-health observation within two minutes. |
| `unreachable` | The target itself has no authenticated heartbeat within two minutes. |

A degraded, stale, or unreachable observation does not change desired state,
clear the last proven live SHA, or queue repair. It appears in ordinary status
and as a coded problem in the scoped agent view. Diagnose the reason and repair
through the owning lifecycle operation or runtime path; do not treat the old
activation result as proof of current health.

## Failed activation

An activation is not an all-or-nothing transaction across Docker and external
providers. A failure may happen after containers, routes, grants, or other
runtime state changed. Wepwawet leaves desired state unchanged but clears the
unit's live SHA because it can no longer assert the previous runtime as live.
It deliberately retains live secret-generation metadata: failed work may have
materialized those generations.

There is no automatic rollback. Use forward repair:

1. inspect the failed operation and target readback;
2. fix the desired document or missing prerequisite;
3. accept a new revision only when desired intent changed;
4. let corrected inputs deliver automatically, or explicitly activate to retry;
5. confirm terminal operation and live state.

Do not retire or purge a unit merely to recover from an ordinary activation
failure. Those commands have different lifecycle meaning and destructive
effects.

## Restart a live unit

```sh
wepwawet unit restart --deployment <deployment> --unit <unit> --wait --timeout 5m
```

Restart is for a hung process in an active, unfrozen Compose unit with a
successful live activation. It refuses desired-retired units, missing live
state, host applications, unenrolled or revoked targets, and targets without
Compose approval. A busy target lane is refused. Application health may be
unhealthy before restart; that is the repair case.

The operation snapshots the last successful live activation, even when a newer
revision is accepted as desired. The target verifies container ownership,
service revision, image and the exact container IDs from its success receipt. Docker
restarts those same long-running containers using each container's live
`StopTimeout` (10 seconds on Linux when unset). An infinite timeout is
refused before restarting anything. The command deadline covers the sum of
those stop periods plus one minute for startup. The usual readiness check
runs afterwards. Completed one-shot services are checked but never
rerun. It does not render Compose files, pull images, recreate containers,
rotate credentials or modify routes, grant projects, named volumes or cache.
Even newer files left by a failed activation cannot be adopted through restart.
A missing or mismatched container requires ordinary forward activation.

Success requires the ordinary readiness predicate for every service (up to
90 seconds), and leaves live and desired revision identities unchanged. The
normal target journal, operation result and system lane own execution and
completed redelivery. A restart failure clears the unit's asserted live SHA
and stale health, retaining desired state and secret-generation metadata as
other failed unit operations do. Inspect the operation and use forward
activation to repair it; restart cannot claim an unknown runtime is live.

Without `--wait` the command prints the queued operation identity. `--timeout`
applies only to `--wait` and defaults to five minutes; expiration returns
nonzero without cancelling the operation. Continue with `operation wait <id>`.

Ordinary activation uses Compose `up -d --remove-orphans` to remove services
no longer declared in this unit's complete project. This preserves declared
services and named volumes. Service-grant helpers have separate project labels
and a separate Compose command path, so unit orphan removal does not remove
their containers. Restart never performs this reconciliation.

## Retire a unit

Retirement starts in the deployment contract. First accept a revision that
keeps the unit declaration but changes its state to `retired`. Only then invoke
`unit retire` for that exact deployment and unit.

Wepwawet compiles cleanup information from the last live revision when one is
known, otherwise from the desired revision. This preserves the identities of
resources that must be withdrawn even when the new desired document no longer
uses them.

Retirement refuses a database provider that still serves an unpurged consumer
database. Both central catalog state and the target's live database state are
checked. Remove and purge consumers through their supported lifecycle first.

For an ordinary unit, target retirement:

- stops and removes the Compose containers and networks;
- leaves named volumes intact;
- withdraws owned routes and service-grant ingress;
- removes unit secret/config material and deactivates owned IAM applications;
- deactivates backup schedules and revokes unit database credentials;
- retains the unit identity and state needed for later dependency checks and
  purge.

Cross-target consumer retirement uses the same provider-first fleet ordering
as activation. Providers activate their updated grant configuration first;
the consumer retires last. A listener belonging to the retired grant is
released only after every provider has applied revocation. Retirement refuses
a fleet grant that is still desired.

Successful central finalization records the retired revision and time, clears
live SHA and live secret versions, and removes central route, publication, and
listener state. A failed retirement also clears live SHA because the runtime
can no longer be asserted as live. Correct the failure and repeat retirement;
target cleanup and journaling make that the supported forward path.

Repeating retirement after it has completed returns success without repeating
the mutation.

If the attached deployment project was deleted before retirement could be
declared, use `unit retire --abandon --confirm <deployment>/<unit>`. This is a
repair boundary, not an alternative delivery path. Wepwawet first proves that
the recorded forge project no longer exists, then derives cleanup from the
successful activation payload matching the unit's live SHA. Successful
retirement records the unit as retired so the ordinary purge, detach and
unbind sequence can continue. The exact confirmation prevents a missing forge
project from turning an operator typo into runtime cleanup.

## Purge a retired unit

Purge removes retained Wepwawet-owned unit state. It is not a general volume
deletion command. The current command requires an exact confirmation equal to
`<deployment>/<unit>` and admits only a unit that:

- is recorded `retired` by an accepted desired revision or successful
  abandonment retirement;
- completed retirement;
- is stateless according to its durable unit history, or the operator supplied
  `--retain-volumes` after inspecting the named volume identities;
- has no retained dependency that blocks cleanup.

An already completed purge is an idempotent success. If a queued purge fails
after `purge_started_at` is recorded, repeating the same exactly confirmed
command may queue another attempt; desired revisions remain blocked until the
purge completes.

For this lifecycle, stateless means the unit has never owned a durable Compose
volume. Deleting volume declarations from a later document does not make a
historically stateful unit stateless. For a stateful unit,
`--retain-volumes` reuses its successful retirement payload, removes retained
Wepwawet unit state and loopback allocations, and records purge complete while
leaving every named Docker volume intact. The command never deletes named
Docker volumes; their later disposition is a separate operator decision.

Logical databases are tracked separately from Compose volumes. A stateless
consumer unit may therefore purge its owned consumer databases. Wepwawet first
removes their central catalog ownership, then durably marks purge as started
while queuing target work. The target drops those consumer databases before it
removes owned IAM applications, retained unit bundle/state, and loopback port
allocations. Provider purge remains blocked while retained consumer databases
exist.

When the target collects a confirmed purge, Wepwawet uses its activation and
restore history to authorize connection resets, lease revocation and deletion
of the unit's database roles and connections in OpenBao. The target keeps its
active grants. Wepwawet removes the extra permissions before acknowledging
either success or failure. If OpenBao is unavailable, the operation stays in
progress until the target can report the result and cleanup succeeds.
A new attempt obtains its own permissions. Upgrade both the controller and
target before purging so the target receives the retired role bindings.

After target success, Wepwawet destroys purge-eligible owned secret authority
material and records the purge time. This crosses destructive boundaries and
is not rolled back if a later stage fails. Inspect the recorded purge state,
fix the failing dependency, and repeat the exactly confirmed command when the
operation failed; do not recreate old credentials manually.

Only after purge succeeds may a later accepted revision remove the unit
declaration. Once purge has started, the declaration cannot be reactivated or
mutated into a different unit.

## Abandon a unit on a removed host

Retirement and purge run on the unit's target, so neither can finish once that
machine is gone for good. After accepting `state: retired` for the unit and for
its host in the platform document, complete both centrally:

```sh
wepwawet unit abandon --deployment <deployment> --unit <unit> \
  --confirm <deployment>/<unit>
```

The command works whether or not the unit finished retirement while its host
still ran, and queues nothing for the target. It refuses a unit that is desired
active or frozen, a target that reported within the current-health window, a
host still desired active in the platform document, a pending secret rotation,
and a database provider whose consumers on that target are not purged yet;
abandon those consumers first. A consumer of a fleet service grant whose
provider still listens for it is refused too: queue `unit retire` so the
provider revokes the grant, then abandon the unit.

In one transaction Wepwawet records the unit retired and purged, fails its
operations that still wait for the machine, and releases its routes, listeners,
publications and logical database catalog entries. The server then withdraws
the DNS records and the target's database permissions for that unit, retrying
every minute. Repeat the command to read `cleanup=pending` or
`cleanup=settled`. The availability worker removes the unit's probes on its
next pass because the unit is no longer live.

Nothing on the machine is touched. Backups stay, and so do secret values in
OpenBao with their catalog entries, unlike after an ordinary purge; retire and
remove a secret declaration to destroy its value. An OIDC application that was
still active stays in the identity provider. The `unit_abandonments` table
keeps a value-free record. Afterwards an accepted revision may remove the unit
declaration, and `executor abandon` can forget the host's user executors.

## Inspect declared volume identity

`unit volumes` is a read-only declaration view. For the requested declared
unit it prints the derived Docker volume name and sorted Wepwawet ownership
labels for backup coverage. It does not contact the target, prove that a volume
exists, inspect its contents, create it, or delete it.

The labels identify deployment, unit, logical volume, and backup declaration.
They are the values target activation uses to reject unknown or incorrectly
owned durable volumes. Use target/runtime tooling when the question is whether
the volume actually exists or what it contains.

Current-build limitation: the command iterates all deployment backup
declarations, including database coverage. A database declaration has no
Compose source volume, so its derived output is not evidence of a Docker
volume. Treat only rows backed by a `volume` backup declaration as volume
identity. The [deployment contract](deployment-contract.md) is the authority
for distinguishing volume and database backup sources.

## Safe status interpretation

Unit status reports lifecycle facts independently:

- desired unit state and immutable target placement;
- live SHA, when Wepwawet can assert one;
- retired revision and retirement time;
- purge start and completion times;
- live secret generations and resource-specific readback;
- current health, observation time, and per-service sanitized reasons for a
  live unit;
- open or failed fleet runs and their ordered participants.

Individual unit lifecycle operations are read through `operation show <id>`;
keep the identity printed by the lifecycle command. See
[operation tracking](operations.md) for the available identity lookup surfaces.

A useful reading order is:

```text
desired unit -> current operation/fleet run -> live SHA -> resource readback
```

If the layers disagree, stop at the first transition that did not complete.
That is the boundary to repair; later-looking runtime evidence does not make an
earlier central transition complete.
