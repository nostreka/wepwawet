# Backups and restore

Wepwawet owns one backend-neutral backup subsystem. Every durable source —
deployment coverage, platform foundations, fixed host state and the recovery
seed — is one kind of **backup point**, captured by the same root-owned Kopia
broker on the target that owns the data, written independently to the two
Mnemosyne destinations and recorded centrally with one sanitized result per
destination.

## Standard policy

The applied catalog accepts exactly one executable policy, `standard`. A
deployment may select `standard` or explicitly opt out with `none`; provider
names are not policy identities or compatibility aliases.

The policy has two destination-aware captures:

| Capture | Required destinations |
|---|---|
| `frequent` | `mnemosyne-sftp` |
| `daily` | `mnemosyne-sftp`, `mnemosyne-b2` |

Together the two captures produce four points a day: `daily` at 00:xx writes
both destinations and `frequent` writes `mnemosyne-sftp` at 06:xx, 12:xx and
18:xx. Each capture carries its UTC calendar and the width of its delay window.
The offset inside that window is not random: it is derived from the schedule
identity and the nominal event, so it is stable across restarts and
reactivations while spreading the fleet across the window instead of starting
every target at the same second.

SFTP retains recent, daily and monthly points. B2 retains daily points.
Repository URLs, credentials and Kopia configuration stay outside the catalog.

The four sources referenced by a recovery seed (OneDev, Wepwawet, Headscale
and OpenBao) each have two stable SFTP histories. Their two-destination
captures keep the original source identity and the standard policy. Their
SFTP-only captures use the same identity with a `-frequent` suffix and inherit
only the latest count. The current limit of 28 covers a little over nine days
at three such captures per day. This keeps the evening capture from replacing
the seed's overnight point in the daily and monthly slots. Both identities
read the same tree on disk. Existing snapshots keep their original identities
and remain discoverable by point tag until they expire.

Apply and inspect the value-free catalog with:

```sh
wepwawet backup-policy apply --source-revision <40-hex-commit> <catalog.yaml>
wepwawet backup-policy status
```

Revision and source-commit monotonicity remain strict: a lower revision, changed
content under the same revision, or changed content from the same source commit
is rejected. Exact content replay is idempotent.

## Mnemosyne destinations

Every backup point — application, foundation and recovery seed alike — is
written to two separately operated Kopia repositories:

| Destination | Repository |
|---|---|
| `mnemosyne-sftp` | Mnemosyne Storage Box, reached over SFTP |
| `mnemosyne-b2` | Mnemosyne bucket, reached through B2's S3-compatible API |

Each protected target has its own independent repository beneath each
destination, at a location derived from the target id alone:

| Destination | Location of target `<id>` |
|---|---|
| `mnemosyne-sftp` | `repository/<id>` on the Storage Box |
| `mnemosyne-b2` | object prefix `<id>/` in the bucket |

Neither destination mirrors the other. The per-target boundary isolates
maintenance and accidental repository damage; the independent destinations and
immutable B2 are the protection against destructive failure.

### The global access bundle

The fleet deliberately shares one global access bundle: the main Storage Box
identity, one bucket-wide B2 key and one repository passphrase. There are no
Storage Box subaccounts, per-target provider keys or per-target passwords, so
the physical recovery root can open every target's repository through either
surviving destination knowing only that target's name.

OpenBao holds that bundle and delivers it to root-owned brokers only. The
values reach the node as root-only files, reach Kopia by environment, and never
enter an argument vector, a log line, a repository or the network-facing
Wepwawet process. Provider administration and the read-only recovery
credentials stay outside every runtime broker.

### Repository provisioning

Before either broker runs, the target's root provisioner connects both
repositories from the delivered bundle, creating either one that does not exist
yet, and refreshes their shape:

- retention is written onto the repository itself from the same backup-policy
  catalog the control plane applies, so it survives without a running Wepwawet
  instance. Kopia uses the catalog's `six_hourly` count as `--keep-latest`.
  For a single history with four points per day, 28 covers seven days. Sources
  that stage each capture in a per-point or per-generation directory pass their
  stable parent directory to Kopia via `--override-source` (and apply policies
  to that same stable source) so retention groups successive points of the same
  source together;
- `mnemosyne-b2` is created with 30-day `COMPLIANCE` object locks. No operator,
  including the B2 account root, can shorten or remove retention inside that
  window;
- full maintenance runs every 168h and, on B2, extends object locks as part of
  that cycle — every lock is renewed with more than three weeks of margin.
  Maintenance is owned by the target's own root, so the cycle runs beside that
  target's captures.

The step is idempotent and refuses to reuse a configuration that opens another
location: a repository already holding another target's history is a hard
failure, never something to silently reconnect over.

## Sources

| Source | Identity | Capture | Read-back proof |
|---|---|---|---|
| deployment volume | `<deployment>/<unit>/<backup>` | live read of the owned volume | the tree materializes |
| deployment volume, quiesced | `<deployment>/<unit>/<backup>` | quiesced copy of the owned volume into an immutable per-point tree | the tree materializes |
| deployment database | `<deployment>/<unit>/<backup>` | online logical dump staged in the target-owned volume | the tree materializes |
| `wepwawet-sqlite` | source | SQLite online snapshot into an immutable per-point tree | `PRAGMA integrity_check` plus artifact metadata |
| `headscale-sqlite` | source | SQLite online snapshot plus the Noise private key | `PRAGMA integrity_check`, key shape, artifact metadata |
| `openbao-raft` | source | anonymous `/v1/sys/leader` lookup, then `bao operator raft snapshot save` against the leader IP with the configured API port and TLS name, token supplied only by environment | fixed archive members, Raft metadata and the snapshot's own SHA-256 manifest |
| `onedev-state` | source | live read of the composed forge tree | a current online database export and at least one project repository |
| a host source, such as `holly-printer` | source | live read of the trees declared in root-owned host configuration, with online snapshots of declared SQLite databases | the declared files and trees are present and non-empty, `PRAGMA integrity_check` |
| `seszat-state`, `seszat-state-<label>` | source | native owner files and online SQLite backups | environment identity, operator binding, keep directory, SQLite integrity and the Connect session ledger when present |
| `tet-state` | source | crash-consistent copy of Tet's entire owner-state tree while its app and desktops are paused | the non-empty owner-state tree materializes |
| `recovery-seed` | source | one generation assembled from the confirmed foundation points | every file against the manifest, every state artifact, references, sealed set |

Deployment coverage is declared in the deployment document:

```yaml
x-wepwawet:
  backups:
    application-data:
      source: {volume: data}
      policy: standard
      consistency: live       # or: stopped, stalwart
    application-database:
      source: {database: database-import}
      policy: standard
```

Every durable named volume and imported logical database is covered exactly
once or explicitly marked `none`. Neither declaration can name a destination,
repository, credential, command or host path.

Platform sources are declared by the target that holds them, in its root
broker's configuration (`WEPWAWET_FOUNDATION_SOURCES`), and reported as host
facts. Cedar declares `wepwawet-sqlite`, `headscale-sqlite`, `openbao-raft` and
`recovery-seed`; Dogwood declares `onedev-state`; Holly declares
its host source `holly-printer`; Alder declares `tet-state` once its
rootless runtime and broker inputs are prepared. The applied backup module
observes each source's declaring target as `foundation/<source>`. These fixed
host-state sources use the same scheduling and broker boundary but are not
foundations and never enter the recovery seed.

### Native Seszat

Enable `seszat-state` or a named `seszat-state-<label>` source only on a host
with a populated native installation for that account. A label uses the same
lowercase identifier format as other Wepwawet identities (1–30 lowercase letters,
digits and single hyphens). On a single-owner target the root broker sets
`WEPWAWET_SESZAT_USER` to the approved local account for `seszat-state`. When a
host backs up more than one local owner, set `WEPWAWET_SESZAT_USERS` to a
comma-separated list of `<source>=<account>` bindings (for example
`seszat-state=jamie,seszat-state-lee=lee`, or keep
`WEPWAWET_SESZAT_USER` for `seszat-state` and bind additional sources in
`WEPWAWET_SESZAT_USERS`). Each configured source maps to one distinct local
account, and the broker never derives a login from the source name or a request:
an unconfigured source, conflicting `seszat-state` binding or duplicate local
account fails closed. The broker runs each export as its configured account
using `/usr/bin/setpriv`. It needs `PrivateTmp=yes`, temporary space for the
largest database under `/var/tmp` and room for one retained export per
configured Seszat source under the capture root.

The export includes `~/keep` and selected files from
`~/.local/share/nostreka/host/userdata`. These include the state and routing
databases, identity and account files, Connect secrets and pairing databases,
settings, the shared settings connection and its pending changes, keybindings,
themes, conversations, attachments, HTML versions and browser artifacts.
Worktrees, clones, caches, runtime locks and local bridge descriptors stay out.
The exporter skips the supervisor’s private Tet and standalone library sockets.
The `~/keep` directory itself must be a real directory. Below it, the exporter
preserves symbolic links verbatim, including broken links. Neither export nor
read-back follows them. Restore with links preserved and do not dereference
them when inspecting scratch data. Absolute links can point back to live files.
Links in `userdata` and other unsupported special files still fail the export.
Each SQLite database has its own consistent online snapshot. For a
coordinated cutover, stop writes before the final capture.

For a combined home, restore `secrets/tet` with the engine. It includes the
contact configuration, `tet.sqlite`, local Space files and the Tasks ledger
`tasks/tasks.db`. Check each database independently. A new paired home uses
`secrets/connect.json`. A home merged from two paired installations keeps
`secrets/seszat.json` and `secrets/tet/connect.json` with their respective
Fleet histories. Leave the old services offline and check both identities,
withdrawn grants and an existing task before reopening access. Only the
configured account is included. Arrange separate backups for remote storage
and personal browser profiles.

`secrets/seszat.json.lock` is included despite its name. Connect records there
which host sessions it issued, and needs the record after a restore to revoke
them. The listener holds this database exclusively, so the export copies the
file and its rollback journal to private temporary space, recovers the copy
there and stores one standalone database. A ledger that keeps changing or fails
verification fails the export. A host without one is valid.

Each configured source keeps its own capture tree (`<capture>/<source>/current`),
point marker, Kopia source path and `wepwawet-source:<source>` tags. Both
repositories use the same staged bytes and the same stable source path across
points, with Zstd and `FIXED-128K` scoped to that path. A retry reuses the
committed export. Read back each point and destination separately and verify
SQLite integrity, including `secrets/seszat.json.lock` when present, before
restoring `userdata` and `keep` to the owner. Preserve private permissions and
confirm the stored home and Connect identity before starting the service on a
replacement host.

### Online Stalwart snapshots

The Nostreka Stalwart fork supports `consistency: stalwart` for its data
volume. The root broker resolves exactly one live owned writer, verifies that
the volume is mounted at `/var/lib/stalwart`, then invokes the fixed command
`/usr/local/bin/stalwart --snapshot <point>` inside that container. The command
uses the server's local control socket; it opens no public management endpoint
and requires no new credential.

Stalwart creates a durable RocksDB checkpoint with preserved filesystem blobs
under the data volume's `.snapshots/<point>`. Kopia reads that immutable tree
while mail continues running. The broker rejects symbolic links and special
files. A failed destination leaves the same snapshot available for retry until
the next capture supersedes it. Creation reuses an existing completed point,
including after a server restart. After
every required destination succeeds, the broker invokes
`/usr/local/bin/stalwart --snapshot-release <point>`.
Release is idempotent and works on retained points across server restarts.

The broker serializes capture and upload. A new point releases superseded
point directories, matching stopped-capture retention and preventing failed
uploads from pinning obsolete mail indefinitely. The `.snapshots` namespace
belongs to this adapter; use the Wepwawet backup command for manual captures.

The restored tree has the ordinary Stalwart data layout. Bootstrap
configuration remains covered by its separate volume declaration. This mode
requires the fork's snapshot command and its supported RocksDB/filesystem
layout; it fails explicitly for another application or an unsupported store.
It does not fall back to a live file copy or stop the service.

### Quiesced volume trees

A volume declaring `consistency: stopped` is not read live. The root broker
copies it into an immutable per-point tree under
`/var/lib/wepwawet-broker/capture/application/<deployment>/<unit>/<backup>/<point>`
and both destinations snapshot that copy, so nothing is uploaded while the unit
is down. One capture is:

1. Resolve the covered volume by the ownership labels activation wrote — the
   same boundary a live capture uses.
2. Ask the runtime for every live container on the host and keep the ones that
   can write that volume — by its name, or by a read-write bind of the owned
   directory, something inside it, or a tree containing it. A live writer that
   is not this unit's — another unit's container, or one carrying no Wepwawet
   label — fails the capture before anything is stopped. The broker will not
   stop a container it does not own, and will not copy underneath one that
   keeps writing. Read-only mounts are not writers and are ignored. This is
   what the container runtime reports about containers: a bare host process
   writing the same directory is outside it and is not detected.
3. Check every running member against the exact container IDs from the
   target's successful activation. Selectively updated services can have
   different revision labels. For older activations without those IDs,
   require one common `com.wepwawet.desired_sha` as before.
4. Refuse if the capture root cannot hold the copy plus five percent, measured
   before anything stops.
5. Stop those writers with the capture’s 30-second grace, copy the volume whole
   (`cp --archive --reflink=auto`: a complete independent tree, never a link
   into live data), and start exactly those containers again. The writers are
   resumed on every path out of the copy — a copy error, a stop Docker only
   partly applied, a 30-minute copy timeout. Containers that were already
   stopped are left stopped.
6. Flush the copy to stable storage and commit it by rename, then make the
   commit itself durable. Both happen after the writers are back, so the
   barrier costs no downtime. A tree that cannot be flushed is removed, because
   nothing proves it complete. A tree that was flushed and named but whose
   directory entry could not be made durable is kept and the capture fails: its
   bytes are on disk, so the retry flushes that entry again and reuses the copy
   rather than taking another outage.
7. Snapshot the committed tree to each destination.

Readiness is not gated: the broker starts the containers and the ordinary
target health path observes them, exactly as after any other restart.

A failed copy reports why without reporting where: the tool's own reason is
kept — a full disk, a read error, the time bound — and every operand is
dropped, so no path reaches the recorded point.

The tree is released once every destination holds the point. A capture that
failed keeps it, so the redelivered operation archives the copy the quiesced
unit already produced instead of taking a second outage; the next capture of
the declaration sweeps any tree that is no longer the point being written, so
at most one staged copy per declaration sits on disk.

The outage is one stop, one whole-volume copy and one start, and it repeats on
every scheduled capture of that declaration — four times a day under the
standard policy, not once. The mode is worth its cost for a store whose live
bytes are not a valid backup, and is the wrong default everywhere else.

If the broker process is killed between the stop and the start, the writers
stay stopped: nothing outside that process restarts them. Recovery is the
ordinary forward path — `wepwawet unit restart`, or the next activation.

### Fixed foundation trees

A fixed foundation (`wepwawet-sqlite`, `headscale-sqlite`, `openbao-raft`) is
captured into one immutable per-point tree under
`/var/lib/wepwawet-broker/capture/<source>/<point>`: `manifest.json` naming
the point, the source and every component with its format, capture time, size,
SHA-256 digest and validation method, beside `state/<artifact>`. Both
destinations snapshot that exact tree, so a destination repaired after a
partial write receives the capture its peer already holds. The capture root
keeps only the newest point of each source.

| Component | Artifact | Validation |
|---|---|---|
| `wepwawet-sqlite` | `state/wepwawet.sqlite` | `sqlite-integrity-check` |
| `headscale-sqlite` | `state/headscale.sqlite` | `sqlite-integrity-check` |
| `headscale-noise-private-key` | `state/headscale-noise-private.key` | `regular-nonempty-file` |
| `openbao-raft` | `state/openbao.snapshot` | `raft-snapshot-checksums` |

A stale component fails the point before a byte reaches a repository and is
named in the result; older points are untouched.

### The forge tree

`onedev-state` is read live from the composed tree
`/var/lib/wepwawet-broker/capture/onedev-state`, which the broker's service
unit binds read-only from the fixed host trees:

| Tree | Host tree | Excluded inside it |
|---|---|---|
| `conf` | `/srv/onedev/conf` | — |
| `site` | `/srv/onedev/site` | `index/`, `cache/`, the `projects` link |
| `projects` | `/srv/bulk/onedev/projects` | `*/builds/*/*/artifacts/` |

`site/db-backup` is OneDev's own online database export and the protected copy
of the database; the live embedded database is deliberately outside the tree.
A capture is refused before a byte reaches a repository unless the newest
export exists, is not empty and is less than three hours old, and unless the
project store holds at least one repository. The two repository writes of a
live tree necessarily see it at different moments; a read-back proves the
same completeness check on what came out, not a shared fingerprint.

### Host sources

State that belongs to a host rather than to a deployment can be backed up as a
host source. The target's root broker reads the definitions from the
root-owned file named by `WEPWAWET_HOST_SOURCES_FILE`:

```json
{
  "holly-printer": {
    "ignore": ["/gcodes/.thumbs/"],
    "required_files": ["config/printer.cfg"],
    "required_trees": [{"path": "gcodes", "extensions": [".gcode"], "exclude_prefixes": [".thumbs/"]}],
    "sqlite_snapshots": [{"input": "/srv/printer/database/state.db", "target": "database/state.db"}]
  }
}
```

The trees themselves are bound read-only beneath the broker's capture root as
`<capture-root>/<source>`. `ignore` leaves replaceable data out. Capture and
read-back both require every declared file and at least one matching non-empty
file in every declared tree. A database listed in `sqlite_snapshots` is copied
transactionally into the composed tree, and its integrity is checked again
after read-back. An interrupted point retains that snapshot by point ID until
both destinations hold it, so a retry cannot split one point across two
database moments.

These host paths and exclusions are root-owned target configuration. A request
or a deployment document can name only a declared source, never a path.

### Tet owner state

`tet-state` copies the complete protected `/var/lib/tet/state` tree: OMB JSON
and databases (including their journals), persistent Codex home, desktop
workspace and browser profiles. There are no exclusions inside this tree.
Podman image/storage caches, immutable releases and Wepwawet executor
credentials must live outside it. The dedicated `tet` user owns no unrelated
workloads; host processes outside these containers must not write the state
tree during capture.

The root broker uses the local Podman remote client against Tet's own Unix
socket. It pauses `tet-omb` only when its label `re.nos.tet.role=server` agrees,
then discovers and pauses OMB desktops named `openmausbot-computer` or
`openmausbot-computer-*` with both `com.openmausbot.local-vm=1` and
`com.openmausbot.workspace=1`. Discovery runs again after pausing the server,
so that server cannot create another desktop during capture. An unquiesced
container mounting the state tree fails the capture; it is never paused unless
the Tet/OMB ownership checks pass.

Pausing preserves the foreground host-application launcher and avoids its
restart policy introducing a competing writer. This is a filesystem
crash-consistent capture, not a graceful application export: all files and
database journals are copied together without writers. Containers already
stopped or paused stay that way. The broker unpauses only containers it paused,
desktops before the server, even after a failed pause or copy, and resumes them
before either repository upload. A private `resume.json` records that
obligation before each pause. A failed unpause or abruptly interrupted broker
keeps the record; the next `tet-state` capture first resumes those exact
container IDs. The record is outside the backed-up tree. If the runtime is
unavailable, restoring runtime access and retrying capture is the recovery
action.

The independent copy is flushed and committed beneath
`<capture>/tet-state/<point>`. Both standard destinations read the same point;
a failed destination retry reuses it without pausing again. The broker retains
only the newest point, following the fixed-source staging model. Read-back
restores into the existing root-owned destination scratch directory and proves
the tree is readable and non-empty; it never overwrites live owner state. To
recover the application, stop only the PoC through its normal lifecycle,
restore the whole tree with its ownership/permissions, and start it again.
Exercise account/database recovery in an isolated tree before relying on real
owner credentials; read-back alone does not prove application startup.

Alder's root-owned adapter configuration must supply:

```text
WEPWAWET_TET_PODMAN_SOCKET=/run/user/<tet-uid>/podman/podman.sock
WEPWAWET_TET_STATE_ROOT=/var/lib/tet/state
WEPWAWET_PODMAN_BIN=/usr/bin/podman
```

The state path and Podman executable have the defaults shown; the socket is
required and accepts only `/run/user/<positive-uid>/podman/podman.sock`.
The broker's service sandbox must expose the state tree read-only at its same
absolute host path (container mount ownership is checked against that path),
the live rootless socket (including its parent directory so socket recreation
works), and a writable, root-only capture tree. The state bind is:

```text
BindReadOnlyPaths=/var/lib/tet/state
```

Podman freezing requires a working rootless cgroup-v2 freezer on Alder;
exercise pause/unpause through this exact socket and broker sandbox. The
target daemon's `WEPWAWET_FOUNDATION_SOURCES` must include `tet-state`, giving
host facts `providers.backup.foundations: [tet-state]` alongside the existing
backup broker capability. It uses the applied backup module and `standard`
policy; there is no host-path field in a product deployment document and no
extra backup controller or service grant.

## Scheduling

Deployment coverage runs target-locally on the concrete `frequent` and `daily`
captures delivered in the last successfully activated bundle: the target
journals schedule claims and sanitized results, coalesces missed events after
an outage, and reports them over its existing mTLS channel.

Platform sources are planned centrally from the applied catalog. Every minute
the control plane computes, for every fresh backup-capable target and each
source it declares, the newest catalog event with its deterministic jitter, and
queues one `backup.run` for any event that is due and not yet recorded. A
planned point records its nominal event and whether it started on time.

Automatic seed publication waits for all four sources to succeed at both
destinations for the current daily schedule occurrence. A manual replacement
started since that occurrence also qualifies. The control plane queues a
`recovery-seed` capture only when the complete set has changed. An explicit
publication can use the latest successful two-destination points even during
an incomplete round:

```sh
wepwawet backup run --source recovery-seed --target cedar
```

## Manual captures

```sh
wepwawet backup run --deployment <name> --unit <unit> --backup <declaration>
wepwawet backup run --source <foundation> --target <target>
```

A deployment run requires a live unit and the target's `backup` capability.
If a metadata-only change left the unit running its older revision, the
delivery comparison must prove identical effective inputs and both revisions
must declare the same backup. A freeze selects the pinned revision.
A source run requires an enrolled backup-capable target in
the applied module's fleet that declares the source. Manual runs always write
both standard destinations. The queued operation's identity becomes the backup
point, so one capture can only ever produce one point and the target never
chooses it.

Both paths call the same root-owned local Kopia broker. The request contains
logical identities, run kind, point ID and the platform-compiled destination
set; a seed capture additionally carries the referenced foundation points.
Binary path, connected repository configuration, passphrase, lock and every
tree are fixed service state. The daemon has no repository credential and a
deployment cannot select a provider.

## The recovery seed

The seed is the small tree that closes the bootstrap dependency loop for a
cold restore. One `recovery-seed` capture assembles a generation and publishes
it as one capsule to each destination:

```text
manifest.json
state/wepwawet.sqlite            restored from the referenced foundation
state/headscale.sqlite           points' own repository snapshots and
state/headscale-noise-private.key  verified against their recorded metadata
state/openbao.snapshot
artifacts/...                    the pinned pre-forge artifact closure
bootstrap/...                    the bootstrap package
sealed/root-of-trust/manifest.json and the five .age envelopes, opaque
references/foundation-points.json
```

The seed target's root-owned input tree, `/var/lib/wepwawet-broker/seed-inputs`
by default, holds three manifest-bound inputs delivered by the substrate
authority:

| Input | Manifest | Delivered by |
|---|---|---|
| `artifacts/` | `wepwawet-seed-input/1` | platform promotion: the exact binaries and locally importable OCI archives |
| `bootstrap/` | `wepwawet-seed-input/1` | the infrastructure repository's bootstrap package |
| `sealed/root-of-trust/` | `wepwawet-root-of-trust/1` | the recovery material ceremony |

`wepwawet recovery-seed input-manifest --dir <input>` writes an input manifest
after the last file landed. Each input is an exact set: the assembler copies
only what the manifest names, only when the bytes match it, and refuses an
input that holds anything the manifest does not name. The root-of-trust
manifest must name exactly the five fundamental items in order; Wepwawet
never opens an envelope. `wepwawet recovery-seed synthetic-material --dir
<sealed input>` writes a complete synthetic set for exercising the path; it
writes only into an empty directory. `wepwawet recovery-seed sealed-material
--dir <sealed input> --candidate <dir>` installs a candidate exported from the
recovery workbench, atomically and never a synthetic set over a real one; see
[Recovery workbench](recovery-workbench.md).

The state a generation carries is restored from the referenced points'
`mnemosyne-sftp` snapshots and proved against the reference the control plane
selected, so the seed carries exactly what the repositories hold, never a
fresher local capture. `manifest.json` (`wepwawet-recovery-seed/2`) binds the
point, the references with every state artifact's validation, every artifact
and bootstrap file, the sealed set with the digest of its own manifest, and a
closure digest over the artifacts, bootstrap package and sealed manifest. The
generation is verified exactly as a read-back capsule is verified before it is
selected under `/var/lib/wepwawet-broker/seed/selected`; the previously
selected generation is retained beside it.

Each capsule snapshot carries the point, `wepwawet-source:recovery-seed`,
`wepwawet-seed-generation` and `wepwawet-root-of-trust:<sealed manifest
digest>` as repository tags, so an offline recovery lists the generations
either repository holds and picks the newest whose sealed set its sheet
authorizes. A destination is recorded as written only when the manifest read
back out of that repository is byte-for-byte the manifest that went in. A
point retried after a partial publication reuses the generation it already
assembled.

## Backup points and status

One capture produces one immutable backup point. It records the exact required
destinations and one sanitized result for each. A successful destination
carries its Kopia snapshot identity; failures carry only an allowlisted
category. A foundation or seed point also records its validated components; a
seed point records its generation, manifest digest, root-of-trust digest,
whether its sealed set is synthetic, and the foundation points it references.

```sh
wepwawet backup points [--source <id>] [--deployment <name> --unit <unit> --backup <id>] [--limit <n>]
```

Each point prints its capture line, then one line per destination with that
repository's own outcome, snapshot, failure category and — once proved — the
time a read-back reproduced it, then one line per component. There is no
aggregate copy count: a point that reached one repository and not the other
reads as exactly that.

The allowlisted categories are `request`, `ownership`, `runtime`, `kopia`,
`lock` and `broker`. Exact replay is a no-op and the same point ID cannot be
rewritten. Deployment status shows the latest scheduled point per declaration.

Every repository write embeds the point and its logical identity as tags, so
the point is discoverable inside either repository on its own, with nothing
but the Kopia binary, the repository location and the passphrase.

## Read-back

```sh
wepwawet backup readback --point <id> --destination <id>
```

One command reads one repository on the target that captured the point.
Proving both destinations means running it twice, once each; one repository
never stands in for the other. Wepwawet refuses before queueing when that
destination's own write did not succeed.

The broker resolves the point by its repository tag, requires the snapshot the
capture recorded there, restores into its own absent scratch leaf under
`/var/lib/wepwawet-broker/recovery/<destination>/<point>`, and runs the
source-specific proof from the table above. A seed read-back additionally
requires the manifest to name this point. Every point and destination has its
own leaf; another read-back never clears its neighbor.

A read-back runs beside captures, database restores, deployments and other
mutations on its target, because it writes only its own scratch leaf. It
excludes other read-backs on that target and, except for captures, every
operation of the deployment whose point it reads. Wepwawet refuses to queue
one of those beside the other. The broker keeps a separate read-back lock,
named after its Kopia lock with a `.readback` suffix, and its socket must
accept more than one connection.

The work deadline is the operation's first target journal `received_at + 12h`.
Redelivery and target restart preserve that absolute deadline. Kopia commands
use the remaining budget; the target waits one extra minute for the sanitized
answer, and the broker service has a `12h 2min` outer timeout. The operator
command waits up to `12h 2min` for the recorded operation result. Target shutdown
closes only the exchange, leaving the separately owned broker to finish and
persist its receipt before replying.

A root-owned receipt binds the point, source, destination, snapshot, original
operation/deadline and the complete extracted tree's fingerprint. The
fingerprint covers every entry's name, size, modification time, ownership and
filesystem identity. It does not read file contents again: Kopia authenticates
them while restoring, and later damage on the scratch disk goes unnoticed. A
receipt written before this rule keeps its content fingerprint. Redelivery
replays that validated result before contacting Kopia. A missing, edited or
replaced completed tree, an unusable receipt, or an expired deadline ends the
operation explicitly; it never grants a fresh extraction budget. A deliberate
new `backup readback` can reproduce an absent leaf again. An existing changed
or unreceipted leaf requires root inspection and moving that exact leaf aside
before retrying; it is never automatically cleared. When a restore or its
validation fails, the broker removes only the leaf that this invocation
created while holding the read-back lock. It refuses cleanup if that directory
was replaced or mounted, preserving caller-owned recovery input.
Central records the reproduction only when the read-back succeeded, resolved
the recorded snapshot and, for a seed, the recorded manifest digest. The
command prints `readback_reproduced=true reproduced_at=<time>` and exits clean
only on that durable record; anything else exits non-zero naming which
guarantee failed.

The scratch tree is non-live recovery input. Before consuming it, hold that
exact point/destination locally as root on the capturing target:

```sh
sudo wepwawet backup-scratch hold --point <id> --destination <id>
# Consume or copy the selected input using its source-specific runbook.
sudo wepwawet backup-scratch release --point <id> --destination <id>
sudo wepwawet backup-scratch cleanup
```

A completed unchanged tree is eligible 48 hours after its last successful
read-back; a newly queued verification of the same tree refreshes that local
retention, while redelivery preserves the original result and work deadline.
The daily root-owned cleanup runs at 03:40 UTC using the read-back lock. Holds have no age
limit until released. A tree has at most one hold: a second `hold` is refused, and
only the consumer that took it releases it. Release ends protection, and cleanup removes eligible
leaves. Retry a busy lock after its read-back finishes. Unknown,
unreceipted, changed or mounted trees remain for root inspection. It never
follows symlinks into live volumes, removes another destination's unowned
files, or contacts/deletes remote snapshots.

Historical central reproduction remains recorded after scratch expires. A
local receipt always checks its actual tree before replaying success, so a
deleted tree cannot claim current availability. New read-back of an absent
leaf remains possible after a deliberate new operation. Recovery never points
a running workload at scratch, applies a live database, contacts an OpenBao
cluster or opens envelopes merely as a verification step.

## Application database restore

```sh
wepwawet restore database --deployment <name> --unit <name> --backup <id> --run <point>
wepwawet restore switch --deployment <name> --unit <name> --alias <id> --confirm <deployment/unit/alias>
```

A database restore copies the standard SFTP destination and its snapshot
identity from the immutable backup point into the queued operation. The target
asks its local root-owned broker to restore that exact Kopia snapshot into the
declaration's staging volume before loading a new database generation beside
the live one. The point must name the same database alias as the declaration.
The load runs in one transaction. Manual and scheduled dumps use the database
generation in the last successful activation receipt, even while a newer
generation exists. Without that proof the target refuses the dump.
The switch is a separate confirmed step that selects desired
state; the next `unit activate` materializes the new generation. See
[database generations and restore](secrets-databases-and-iam.md#database-generations-and-restore).
Repository locations and
credentials remain broker configuration and never enter deployment intent or
the operation payload. Application volume restore remains outside this
surface.

## Root boundary

The broker's service environment fixes the Kopia binary, both repository
configuration files, the passphrase file, the receipt, capture, scratch and
seed roots and the foundation inputs. Each configuration opens the target's
own repository in one destination and is readable only by root; the
passphrase, the bucket-wide B2 key and the OpenBao capture token reach their
tools by environment, never argv. The target daemon holds none of them and relays only logical
identities. Exact successful results are persisted as root-only receipts
before the broker answers, so a restarted target replays the result instead
of writing a second snapshot.

## Retention and destructive boundaries

The catalog describes destination-specific retention; the root provisioner
writes it onto each repository and root-owned Kopia maintenance executes it. A backup point is evidence of one
sanitized capture outcome, not proof that maintenance and retention continued
indefinitely. B2 object retention is renewed by Kopia maintenance rather than
by Wepwawet.

Backup points are append-only central history: capture facts are immutable
once recorded, a redelivered result is a no-op, and a read-back may only add
one destination's reproduction time. The backup platform module refuses
retirement while any executable deployment coverage still uses it and purge
while any backup points remain. Nothing in this surface deletes a Kopia
snapshot or a repository.

## Failure and forward repair

- Catalog rejection changes nothing. Correct revision/content identity or the
  strict document and apply again.
- Revision coverage rejection changes no desired deployment state. Correct
  exact coverage or apply the missing policy catalog first.
- A failed capture is a durable terminal result that keeps whatever each
  destination actually did. Correct the failed repository, component or
  broker cause and capture again; the retry receives a new operation identity
  and therefore a new point. Do not treat the surviving destination of a
  failed capture as a two-copy point, and do not delete it either — it is
  still one usable copy. A planned foundation event that failed is not
  replanned; the next event runs.
- A capture interrupted by a target restart is not a failure. The broker
  lock admits one capture or restore at a time, so the restarted target keeps the
  same operation or scheduled point open and retries until the original
  process has finished and its receipt answers; a broker that answers a
  non-empty but unusable result, or a socket that is missing, still fails the
  capture. An interrupted logical dump retries from scratch under the same
  central operation or scheduled point. Dump and load containers reserve one
  name derived from their exact staging volume and remain attached to the
  target lifecycle. A job that outlives its CLI blocks another job until it
  exits; the target leaves that capture retryable and never stops or removes
  the orphan. The target and restore broker also hold one per-volume `flock`
  through their staging access. Its mode-0640 file lives in the persistent
  `/var/lib/wepwawet-database-job-locks` directory, provisioned by the target
  Ansible role as root and the target group, mode 2770. Both processes lock
  read-only descriptors on Linux; files are never unlinked or replaced on
  completion. A surviving restore broker therefore excludes jobs launched
  by a restarted target. Under that lock the broker checks the same container
  name before clearing staging, covering an orphan after its CLI's lock ends.
  A completed database dump is reused and holds its staging volume until the
  point's terminal result, even when retirement or a coverage change
  deactivates its schedule meanwhile; until then a manual
  capture or restore of the same database fails with
  `an unfinished capture still holds the database staging volume`. Run it
  again once the capture has finished. Do not queue a replacement capture
  while the original is still open.
- A brokered operation whose queued payload the target cannot execute at all
  fails durably with a value-free rejection instead of being redelivered.
  Central records it as failed and as no coverage; bring target and control
  plane to the same build before queueing the request again.
- A seed capture waits while any foundation source lacks a point both
  destinations hold; `wepwawet-server` logs the missing source once. A failed
  publication keeps every previously published capsule.
- `readback_reproduced=false` is a real finding, not a retry: a snapshot other
  than the recorded one carries the point's tag, the materialized tree failed
  its proof, or central refused to record the reproduction. Investigate before
  capturing again. A read-back timeout does not cancel target work; inspect
  the recorded operation before retrying.
- A failed database restore may still leave a reserved ordinal, now without a
  load proof. Retry the same logical restore: it reuses that ordinal and
  records the proof the switch requires when it succeeds.

No statement here promises that a service is recoverable end to end. That
claim requires an exercised, environment-specific runbook and evidence beyond
the capability records Wepwawet currently exposes.
