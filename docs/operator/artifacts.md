# Artifacts

Wepwawet has two independent artifact systems:

| System | Identity | Bytes | Consumer |
|---|---|---|---|
| product OCI delivery | product repository, source commit, package path, OCI digest | OneDev container registry | deployment service image promotion |
| generic artifact registry | family, version, platform variant | Wepwawet content-addressed blob store | host-application, agent and user-configuration installations, and managed-host runtimes |

An OCI report is not a generic registry publication, even when both represent
the same build. They have different authorization, verification, retention,
and selection rules. Product OCI reporting and promotion are documented in
[Repositories, revisions, and delivery](repositories-revisions-and-delivery.md#product-oci-reports).
## Look up product reports

On the control-plane host, run the local operator command with the exact
bound OneDev product path and its full source commit.

```sh
wepwawet reader artifacts --project example/product --source-commit 0123456789abcdef0123456789abcdef01234567
```

The JSON response contains `repository`, `source_commit` and an `artifacts`
array ordered by package path. Each report includes `package_path`, `digest`
and `promotion`. When known it also includes `deployment_repository`, `service`, `unit`,
`release_group`, the project-scoped `pull_request` number and `pull_request_url`.
The command reads local records only. It requires local operator access.

The optional `public_inputs` list belongs to that exact report. The same
publisher declarations appear on the artifact in repository status and
on each corresponding `sources[]` entry in the fleet view. A missing list
means the source is unknown. Use `current` to distinguish a selected report
from other candidates for identical bytes. Where no candidate is marked,
leave selection unknown. A frozen or older live revision cannot inherit the
selection of a different desired workload.

An empty array means no report was recorded for that product and commit.
An invalid selector, unavailable store or unbound product returns an error.
`unmatched` can also occur before promotion reconciliation finishes. Neither
a missing report nor a promotion state confirms delivery. Check the unit's
live image and health with `wepwawet reader change`, described in
[Follow one change](repositories-revisions-and-delivery.md#follow-one-change).

The remaining sections describe the generic registry.

## Registry and byte-store boundary

The control plane owns all generic registry meaning:

- immutable names and provenance;
- repository authorization and family ownership;
- ordered publication records and installation selection;
- reference-aware retention and blob metadata.

One target owns only a filesystem content-addressed store. A blob is a mode-0600
file addressed by lowercase `sha256:<64 hex>` and committed by same-directory
atomic rename after the store recomputes its digest. Identical content is
deduplicated across every artifact record.

The target refuses to start the store unless its configured root contains the
`.wepwawet-artifacts` marker. This prevents an unavailable mount from being
silently replaced by an empty local directory. The concrete root, target, and
backup coverage are environment-owned facts.

The byte store listens on the Tailnet-only artifact port. It accepts only an
mTLS client certificate with Wepwawet's reserved registry-client URI identity;
repository tokens, product identities, targets, and user executors cannot
address it directly. The control plane provisions and renews that client leaf,
resolves the configured artifact target's private address, and streams bytes on
behalf of authorized callers. Renewal is serialized through a lock file in the
identity directory, so the running server and an operator artifact command
sharing that directory never replace the certificate under each other; a
command interrupted while waiting for that lock still returns at once.

If no artifact target is configured, its private address is absent, the CA
bundle is unavailable, or the marker-checked store is down, publication,
operator fetch/import, executor fetch, and garbage collection fail closed. A
store that accepts connections but stops answering fails the same way: the
control plane bounds how long it waits to connect, complete the handshake and
receive response headers, and an artifact command interrupted with Ctrl-C
cancels its transfer instead of waiting on the stream.
Registry metadata can still exist while its bytes are temporarily unavailable.

## Names, identity, and immutability

The immutable logical key is:

```text
<family>/<version>/<variant>
```

`family` and `variant` are lower-case names of at most 64 characters, beginning
with a letter or digit and otherwise containing letters, digits, `.`, `_`, or
`-`. `version` may also contain upper-case letters and is at most 128
characters.

That key is unique across both first-party publication and external import. An
exact repeat with matching origin, digest, and applicable first-party
provenance is idempotent. Different bytes, a different origin, repository, or
source commit under an existing key are rejected; there is no overwrite or
force option.

For first-party builds, the first repository to publish any variant of a family
owns that family's repository-build stream. Another repository cannot publish
into it. External imports neither acquire nor bypass that first-party owner,
but their names still share the same immutable keyspace.

## First-party publication

A bound product repository publishes through:

```text
POST /api/v1/registry/{family}/{version}/{variant}
Authorization: Bearer <repository job secret>
X-Wepwawet-Digest: sha256:<64 lowercase hex>
X-Wepwawet-Source-Commit: <40-character commit>
Content-Length: <byte count>

<artifact bytes>
```

The platform repository, deployment children, and unbound callers are not
authorized. Before accepting bytes, Wepwawet proves:

- the name is valid and not occupied by different content or provenance;
- the authenticated repository owns any existing first-party family stream;
- OneDev reports a successful build on the repository's current default branch
  at the exact claimed source commit;
- the request declares its length and stays within the current 2 GiB upload
  limit.

The control plane then streams the body to the byte store, which verifies its
SHA-256. Only after a successful store write does central record the immutable
artifact and provenance. The response reports family, version, variant,
`repository-build` origin, digest, size, repository, source commit, and whether
the result was idempotent.

Known name and ownership conflicts are checked before streaming. A storage or
database failure after a new blob has been accepted but before its registry row
commits can nevertheless leave bytes with no metadata row. Such bytes are not
visible to `artifact gc`, whose candidates come from recorded blob metadata;
storage-level inspection and repair belong to the environment procedure.

Current missing-blob limitation: an exact retry of an already recorded
first-party publication returns the existing metadata without opening or
restoring the blob. If metadata exists but the store lost the bytes, ordinary
first-party republishing does not repair it. Restore the content-addressed store
from its owning backup or other environment-controlled source, then verify a
fetch of the recorded digest.

## External import

An operator deliberately imports either one local file or one HTTP response:

```sh
wepwawet artifact import \
  --family <name> --version <name> --variant <name> \
  --file <path> \
  [--vendor <name>] [--upstream-checksum sha256:<64hex>]

wepwawet artifact import \
  --family <name> --version <name> --variant <name> \
  --from-url <url> \
  [--vendor <name>] [--upstream-checksum sha256:<64hex>]
```

Exactly one source is required. A URL import accepts only an HTTP 200 response
and downloads it to a restrictive temporary file. Wepwawet hashes the complete
file before upload and refuses an optional upstream-checksum mismatch. The blob
store independently verifies the same computed digest during streaming.

The registry records `external-import` origin, vendor, importing local user,
time, source URL when applicable, and the supplied upstream checksum. A local
file path is not provenance and is not stored. `artifact list` currently prints
vendor and importer but not the recorded URL or upstream checksum.

An exact repeated import streams the bytes again; the content-addressed store
deduplicates them and the metadata result is idempotent. This means an exact
external import can also repopulate a missing blob, unlike the current
first-party idempotent endpoint. Idempotence compares only external origin and
digest: changed vendor, URL, importer, or upstream-checksum flags do not update
the original provenance record.

## Managed-host runtime promotion

The independent infrastructure release gateway promotes its verified controller
release into the reserved `wepwawet-runtime` family:

```sh
wepwawet host-runtime promote --revision <full-source-commit> \
  --file <verified-linux-amd64-binary> --sha256 <manifest-sha256>
wepwawet host-runtime status
```

Promotion checks the binary architecture and manifest digest, uploads the bytes
to the artifact store, and records the exact source commit as its version.
Ordinary repository publication and `artifact import` cannot write this family.
The latest promotion selects the desired worker runtime. Repeating an existing
promotion is idempotent and does not move an older retained version to the head.

Managed hosts automatically converge to that release. New hosts install it;
enrolled hosts replace only the Wepwawet binary and restart its target daemon.
Each operation durably captures one artifact before mutation and reuses it on
retry. A verified host step of an explicit platform apply supersedes the
periodic repair's earlier capture for that host, so a later failed step cannot
reinstall an older runtime. Downloads use temporary files and verify both
digest and size before SSH installation. The worker VMs, OneDev agents, and
running build containers are preserved. The controller's own release path
remains owned by infrastructure, so it does not depend on its managed workers
to update itself.

The artifact store must be independent of disposable workers. It retains the
current runtime and any older runtime still referenced by an operation or an
installation. Superseded, unreferenced runtime records have no 72-hour grace;
promotion and regular reconciliation sweep them. Dozens of daily builds do not
create a corresponding collection of runtime directories on every host.

## Streams and selection

Each record receives an ordinal within its family, variant, and origin. A new
repository build marks the previous repository-build record of that family and
variant superseded and starts its retention clock. Ordinary external imports are not
superseded because they remain until explicit deletion. Managed-host runtimes
use the reserved promotion stream described below.

By default, installations resolve the most recently inserted record for their
family and observed platform variant. They accept only repository-build origin
with an exact source commit; a newer external import does not authorize an
application update. An application with `release: <grouped-release>` instead
selects the repository-build artifact whose repository and source commit match
the accepted release. It never falls back to the stream head.

The `state` label printed by `artifact list` derives from the first-party
`superseded_at` field. External imports print `state=head`, so that label alone
does not establish what an installation will select. Inspect installation
desired status for the resolved decision.

[Application packages](application-packages.md) use a single tar.gz containing
`manifest.json` and its payload. Their variants are `application-<os>-<arch>`.
The publication endpoint validates the archive, manifest family and platform
before storing a new registry record. User-configuration packages use
`config-<id>` families and `user-linux` or `user-macos` variants; their manifest
is also validated before publication. Agent bundles and host-service executable
artifacts retain their own formats.

Publication reconciles matching installations immediately. A successful main
publication selects a new version for the next launch without interrupting an
open application. Executor heartbeats, operation completion, and accepted
revision changes also reconcile. An external import can block resolution if it
replaces the head, but cannot supply an automatic application installation.
See [Targets, executors, and installations](targets-executors-and-installations.md#revision-selection-and-reconciliation).

## Readback and fetch

List all records, or one family:

```sh
wepwawet artifact list
wepwawet artifact list --family <name>
```

Each line reports logical identity, origin, origin-local ordinal, list state,
digest, size, and the provenance fields currently exposed by the CLI. This is
registry metadata, not proof that the blob is present or that an installation
has selected it.

Fetch one exact name to a new local file:

```sh
wepwawet artifact fetch \
  --family <name> --version <name> --variant <name> --out <new-file>
```

The command refuses to overwrite an existing path, creates the destination as
mode 0600, hashes while downloading, and removes a partial file on transfer or
digest failure. Success reports the recorded digest and downloaded byte count.

Any authenticated bound repository may use the repository GET endpoint for a
named generic artifact. A user executor has a narrower mTLS path: it may fetch
only artifacts referenced as desired, live, or in-flight by installations on
that exact executor. Neither receives the byte-store credential.

If metadata names a digest the store no longer has, repository and executor
fetch answer an upstream failure rather than silently selecting another
version. Operator fetch also fails. Repair the exact blob; do not create a new
logical name to hide missing content required by an existing installation.

## Retention and references

Retention differs by origin and the reserved runtime family:

| Origin | Retained while | Removal path |
|---|---|---|
| `repository-build` | current first-party head; then at least 72 hours after supersession; and while referenced | automatic sweep |
| ordinary `external-import` | until explicitly deleted; and while referenced | confirmed operator deletion |
| `wepwawet-runtime` | current promotion or an operation/installation reference | automatic sweep without a grace period |

The complete reference predicate covers:

- a managed-host operation's captured runtime;
- an installation's desired version;
- an installation's live version;
- a queued or running host-application selection, agent reconciliation, or user-configuration reconciliation that
  still carries the artifact.

The predicate is checked again inside the deletion statement, not only when a
sweep first lists candidates. A new reference racing deletion therefore keeps
the artifact.

Automatic sweeps run after first-party publication, runtime promotion, regular
managed-host reconciliation, and through:

```sh
wepwawet artifact gc
```

The sweep first removes expired, unreferenced first-party artifact records.
Then it asks the blob store to delete digests no remaining registry record
references. The central blob row is forgotten only after the store confirms
deletion or reports the bytes already absent. Shared content remains while any
artifact record names its digest.

A failed blob deletion is logged as a warning, leaves the blob row intact, and
does not make the whole sweep fail. Inspect the command output and rerun after
repairing the store; a zero exit alone does not prove every candidate was
released. A publication also remains accepted if its post-publication sweep
fails, and a later sweep is the forward repair.

## Explicit deletion

Only external imports can be deleted manually:

```sh
wepwawet artifact delete \
  --family <name> --version <name> --variant <name> \
  --confirm <name>/<version>/<variant>
```

The exact confirmation protects the logical record. Deletion is refused for a
first-party build or any referenced import. On success the command removes the
registry record, reports its digest, and immediately runs the same blob sweep.
The bytes disappear only when no other record references that digest.

There is no undelete. Restore an intentionally deleted external release by
performing a new deliberate import under its now-free immutable name. Before
deleting, check both artifact metadata and installation desired/live/in-flight
state; the command protects Wepwawet references, not unknown external use of a
downloaded file.

## Failure and forward repair

- A digest or upstream-checksum mismatch commits neither the registry record
  nor mismatched bytes. Correct the source or claimed checksum and retry.
- An immutable-name or family-owner conflict is an identity error. Choose the
  intended free version/family or use the owning repository; do not try to
  replace the record.
- A forge verification failure leaves no new record. Repair the exact
  default-branch build evidence and repeat the same publication.
- A failed transfer leaves metadata unchanged. Repair the configured blob-store
  path or mTLS boundary and retry.
- A recorded artifact with missing bytes is catalog/storage drift. Restore the
  exact digest and prove it with fetch; changing desired state is not repair.
- A failed retention pass never invalidates an accepted publication. Fix the
  store and run `artifact gc`, reading warnings as well as the exit status.

This reference does not prescribe CI commands, blob-root paths, host backup
jobs, or installation process control. Those belong to the publishing project,
environment configuration, and installation reference respectively.
