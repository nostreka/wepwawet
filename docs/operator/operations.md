# Operation readback

Every mutation the operator requests becomes a durable record, and the command
that requests it returns an identity rather than a result. `operation show` and
`operation wait` read that record back.

Read the [operating model](model.md) first. An operation is not desired state
and not live state: it is the work that moves one toward the other.

Reading an operation never changes it. Neither command queues, retries,
cancels, resumes, or repairs anything, and neither can be used to unblock a
lane. Forward repair is always the same explicit command that created the work.

## Supported identities

`operation show <id>` and `operation wait <id>` accept any of:

| Identity | Where it comes from |
|---|---|
| target or executor operation | `unit activate`, `unit retire`, `unit purge`, `backup run`, `restore …`, `target queue`, `target image-gc`, and every other queued command |
| fleet run | `unit activate` or `unit retire` on a unit bound to a cross-target service grant |
| platform apply operation | `platform apply` |

An identity that is none of these is reported as unknown. Keep the identity
printed by the queuing command. There is no operation listing command:
`problems` names failed or blocking operations, `target status --id <target>`
names that target's latest operation, and scoped `history` records operation
events. Ordinary deployment `status` includes fleet and rotation runs, open
backup runs and the newest finished run of each backup, but does not list
individual unit lifecycle operations. `backup points` lists earlier backups.

## What the readback reports

The output is one summary line and one line per known stage, in the order the
work happens:

```text
operation=<id> kind=<operation|fleet|platform> status=<pending|succeeded|failed> [run=<id> consumer=<deployment>/<unit>]
stage=<n> name=<name> status=<status> [type=<operation type>] [id=<operation id>] boundary=<where it runs> [subject=<deployment>/<unit>] [reason=<failure class>] [failed-step=<execution step>]
```

`kind` is the shape of the durable record, not what the work does: `operation`
covers everything a target or executor lane carries — unit lifecycle, proof,
backup and restore, credential and installation work — and each stage's `type`
names which. `fleet` and `platform` are the two compound parents.

An operation is `succeeded` only when every stage it is known to need has
succeeded. It is `failed` as soon as one stage has failed. Everything else —
including a stage whose durable record does not exist yet — is `pending`.

Stages cover the whole compound operation, not the record that was asked for:

- a **fleet run** projects every planned participant, so waiting on the first
  provider's operation waits for the consumer too;
- a **host-application** lifecycle operation projects the user executor's half
  and the system-target route half. The route operation is created only after
  the executor half is durably succeeded, so between those two facts the route
  stage is reported `absent` and the whole operation stays `pending`. A
  succeeded application half is never a succeeded activation on its own.

`boundary` names where a stage executes: `target:<id>` for the machine's system
lane, `executor:<target>/<id>` for a separately enrolled user executor, and
`server` for a platform apply step performed by Wepwawet itself.

`subject` names the deployment-owned thing the stage acts on, as
`<deployment>/<unit>` or `<deployment>/<installation>`. It is read from the
same explicitly named payload fields the deployment history projection uses —
`deployment`, `unit`, `installation` — and from nothing else. An operation that
names none of them, such as a platform-source backup or a proof marker, has no
subject.

## Failure reasons

`reason` is a closed classification, never the text a target, executor, or
provider stored:

| Reason | Meaning |
|---|---|
| `target-reported` | the executing boundary reported a terminal failure |
| `broker-<category>` | the backup broker reported one of its allowlisted categories: `request`, `ownership`, `runtime`, `kopia`, `lock`, `broker` |
| `apply-step` | a platform apply step failed; its `subject` and `type` name the resource and action |
| `codex-installer-unavailable` | the executor could not find the Codex plugin installer; check managed CLI delivery on that boundary |
| `permission-denied`, `file-not-found`, `disk-full` | a typed filesystem failure; inspect access, delivery or available space on the named boundary |
| `executable-unavailable`, `deadline-exceeded` | a required executable was not found, or the operation reached its execution deadline |

`failed-step` identifies a classified execution step such as
`service-grant-prepare`, `database-prepare`, `credential-commit`,
`agent-install` or `public-tls-recovery`. The latter with `deadline-exceeded`
means public-route DNS/trusted TLS recovery exhausted its bounded activation
budget. For example, `failed-step=service-grant-prepare
reason=permission-denied` points to grant materialization access on the named
target, without exposing the credential path. The classification comes from
typed errors, not guesses based on command output.

Unclassified failures, including older receipts without these fields, retain
`target-reported`. Their cause still requires the named daemon's logs.

Operation payloads, raw reported results, provider output, and stored error
strings are never printed. Image cleanup additionally projects its validated
image identities, counts and measurements (see below). Unknown reason and step
values are discarded. Use the classified boundary for focused diagnostics and
repair forward with the command that created the work.

## Waiting

`operation wait <id> [--timeout <duration>]` polls the same durable record
until it is terminal. The default bound is 5 minutes.

- Success exits zero.
- The poll is bounded by whatever is left of `--timeout`, so a short bound
  returns when it says it will.
- A failed operation prints its projection and exits nonzero.
- An expired bound prints the current projection and exits nonzero. The
  operation is untouched: nothing is cancelled and nothing is requeued, and the
  same identity can be waited on again immediately.

`unit activate --wait [--timeout <duration>]` is the same wait applied to what
the activation created, which for a fleet activation is the whole run and for a
host-application unit is both halves. Without `--wait`, activation stays
asynchronous and its output is unchanged. `--timeout` is only accepted together
with `--wait`, and it is validated before anything is queued, so a rejected
bound never leaves work running that its operator did not see.

`target image-gc --wait` uses the same durable wait. Its structured receipt is
also available through `operation show`, `operation wait`, and the latest
operation in `target status`, even after partial failure. It contains candidate
and removed image identities, counts, an upper-bound estimate, and the measured
net filesystem reclamation when available. Raw diagnostics and unknown stored
fields are excluded. See [image cache maintenance](unit-lifecycle.md#docker-image-cache-maintenance)
for byte-accounting and truncation semantics.
