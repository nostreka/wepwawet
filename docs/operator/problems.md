# Current problems

`wepwawet problems` gives the operator a concise list of recorded facts that
need attention. It reads the local control-plane store, using the same
deployment diagnostics as the repository-scoped `problems` API, and adds
execution-boundary and platform context.

```sh
wepwawet problems
wepwawet problems --deployment nostreka-homepage
wepwawet problems --deployment nostreka-homepage --json
```

Each entry names a stable problem code, the affected resource and deployment,
a short explanation, and a suggested next command. When a needed unit
transition cannot enter its occupied execution lane, the entry identifies the
operation to wait for. Suggested commands are printed only; inspection never
prepares, reserves, queues, retries or cancels work.

Text output ends with `problems=N`. JSON output is an array of the same
value-free entries; an empty array means no represented problem was found.
Both formats exit successfully after a successful inspection, even when
problems exist. An unknown or detached deployment, invalid arguments or a
failed read exits nonzero; it never produces an all-clear result.

## What is represented

- Attached deployments: missing or differing live revisions, pending
  retirement, current unit health, secret-generation differences, installation
  differences and package-resolution blockers, monitoring/analytics reconciliation failures, and the latest
  failed operation for a subject. The existing bounded diagnostic history
  excludes older failures once newer work has superseded them.
- Service grants: a proxy side of a live grant that its target observed not
  running, or has not observed within two minutes. Application readiness does
  not cover these proxies, so the consumer unit can be healthy at the same
  time. The entry appears under the consumer deployment; see
  [service-grant readback](routes-publications-and-service-grants.md#service-grant-readback).
- Relevant target and executor boundaries: missing enrollment, revoked or
  expired target identity, expired executor certificate, and no authenticated
  heartbeat within two minutes. A target whose desired platform host declares
  `presence: intermittent` reports `target_offline` instead of
  `target_unreachable`; the fleet view lists it as a notice. A target
  registered only to host user executors is not assumed to run a system
  daemon. Unused targets that have never enrolled are omitted from the fleet
  list. Registered user executors are checked even before their first
  enrollment, so unfinished onboarding remains visible.
- Repository bindings: unfinished unbind and overdue repository-token overlap.
- Platform resources: desired lifecycle state not yet proved live, running
  applies, and the latest failed apply. Older failed applies do not remain
  incidents after a newer successful apply.
- Backups: the latest failed copy and overdue successful copy, separately for
  each destination. Application coverage uses the live activation's schedules,
  including frozen units; retired units are excluded. Platform foundation and
  recovery-seed sources also appear in the fleet view. Frequent SFTP success
  never clears a B2 failure. An overdue copy has missed the next nominal
  capture, its maximum randomized delay, and the broker's 12-hour execution
  allowance. The seed also allows time for its foundation inputs. A successful
  copy clears that destination's failure; reads never start a backup.

`--deployment` includes only that attached deployment, its repository and its
unit/installation execution boundaries. A blocking operation can belong to
another deployment sharing the same lane; its identity is deliberately visible
to this local operator. Repository-authenticated HTTP callers retain their
existing exact repository scope and do not gain this fleet access.
A deployment granted as a fleet reader receives the same fleet list, split into
problems and delivery notices, through the fleet read view.

Secret-generation diagnostics concern delivery to active units. Authority-only
catalog entries and retained records for retired units are not missing
deliveries. Database credentials use the lease's selected and granted
generations, separately for each dynamic service binding or once for a shared
issued credential. A completed automatic replacement therefore does not alarm
against an older authority catalog marker; a missing or ungranted delivery
still does. Each alarm identifies the unit, service where applicable, and
expected/delivered generations. Scoped status retains the original inventory
and exposes delivery facts alongside it.

## Interpreting the result

A differing deployment SHA is not permission to upgrade every unit. An active
unit may deliberately retain a stable version while a sibling tests breaking
changes. A declared `freeze` makes that intent explicit: status and planning
show its revision and reason, and revision diagnostics compare its live SHA
with that pin. Missing runtime, an unexpected live SHA, unhealthy state and
credential delivery failures still produce problems. Remove a freeze only as
part of the owning project's explicit release decision.

The command reports recorded state, not a live provider audit or an activation
preflight. Zero problems does not prove that a future activation can resolve
every external prerequisite. It does not run the activation preparation path,
which reserves resources, and it does not replace backup readback or endpoint
checks. Current-health observations retain their ordinary freshness limits.

Start with the named operation or execution boundary. A timeout while waiting
does not cancel work: inspect or continue waiting for the same identity. After
correcting a prerequisite or desired input, use the existing explicit lifecycle
command and verify the final operation and live state. A failed operation's
raw result, payload and provider output never appear in this list.

See [operation tracking](operations.md) for `operation show`, `operation wait`
and activation waiting, and the [operating model](model.md) for the distinction
between desired, operation, live and observed state.
